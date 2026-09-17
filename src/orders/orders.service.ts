import {
  Injectable,
  ConflictException,
  NotFoundException,
  ForbiddenException,
  BadRequestException,
} from '@nestjs/common';
import {
  Prisma,
  OrderStatus,
  PaymentType,
  MovementType,
  LedgerEntryType,
  SyncStatus,
  ProductUnit,
} from '@prisma/client';
import { TenantPrismaService } from '../prisma/tenant-prisma.service';
import { CreateOrderDto, UpdateOrderStatusDto } from './dto/order.dto';
import { CurrentUserPayload } from '../common/decorators/current-user.decorator';
import { validateQuantityForUnit } from '../common/utils/quantity-validator.util';

@Injectable()
export class OrdersService {
  constructor(private readonly tenantPrisma: TenantPrismaService) {}

  async findAll(user: CurrentUserPayload, status?: OrderStatus) {
    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        const where: Prisma.OrderWhereInput = {
          organizationId: user.organizationId,
        };

        if (status) {
          where.status = status;
        }

        if (user.role === 'salesman') {
          where.salesmanId = user.membershipId;
        }

        return tx.order.findMany({
          where,
          include: {
            customer: { select: { id: true, name: true, phone: true } },
            salesman: {
              include: { user: { select: { fullName: true, phone: true } } },
            },
            items: {
              include: { product: { select: { id: true, name: true, sku: true } } },
            },
          },
          orderBy: { createdAt: 'desc' },
        });
      },
    );
  }

  async findOne(user: CurrentUserPayload, id: string) {
    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        const order = await tx.order.findUnique({
          where: { id },
          include: {
            customer: true,
            salesman: {
              include: { user: { select: { fullName: true, phone: true } } },
            },
            items: {
              include: { product: true },
            },
            ledgerEntries: true,
            movements: true,
          },
        });

        if (!order || order.organizationId !== user.organizationId) {
          throw new NotFoundException('Order not found');
        }

        if (user.role === 'salesman' && order.salesmanId !== user.membershipId) {
          throw new ForbiddenException('Cannot access orders placed by other salesmen');
        }

        return order;
      },
    );
  }

  async create(user: CurrentUserPayload, dto: CreateOrderDto) {
    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        // Validate customer access
        const customer = await tx.customer.findUnique({
          where: { id: dto.customerId },
        });
        if (!customer || customer.organizationId !== user.organizationId) {
          throw new NotFoundException('Customer not found');
        }

        if (
          user.role === 'salesman' &&
          customer.assignedSalesmanId !== user.membershipId
        ) {
          throw new ForbiddenException(
            'Salesman can only create orders for assigned customers',
          );
        }

        // Server-side authoritative price and total recalculation
        const productIds = dto.items.map((i) => i.productId);
        const products = await tx.product.findMany({
          where: { id: { in: productIds }, organizationId: user.organizationId },
        });

        let totalAmount = new Prisma.Decimal(0);
        const orderItemsData = dto.items.map((item) => {
          const prod = products.find((p) => p.id === item.productId);
          if (!prod) {
            throw new BadRequestException(`Product ${item.productId} not found`);
          }

          validateQuantityForUnit(
            prod.unit,
            new Prisma.Decimal(item.quantity),
            `Quantity for ${prod.name}`,
          );

          const lineTotal = prod.unitPrice.mul(item.quantity);
          totalAmount = totalAmount.add(lineTotal);
          return {
            productId: prod.id,
            quantity: item.quantity,
            unitPrice: prod.unitPrice,
          };
        });

        const order = await tx.order.create({
          data: {
            organizationId: user.organizationId,
            customerId: dto.customerId,
            salesmanId: user.membershipId,
            status: OrderStatus.pending,
            paymentType: dto.paymentType,
            totalAmount,
            syncStatus: SyncStatus.synced,
            items: {
              create: orderItemsData,
            },
          },
        });

        // Credit order: immediate sub-ledger debit and customer outstanding increment
        if (dto.paymentType === PaymentType.credit) {
          await tx.customer.update({
            where: { id: dto.customerId },
            data: { outstandingBalance: { increment: totalAmount } },
          });

          await tx.ledgerEntry.create({
            data: {
              organizationId: user.organizationId,
              customerId: dto.customerId,
              type: LedgerEntryType.debit,
              amount: totalAmount,
              description: `Credit Sale - Order ${order.id.slice(0, 8)}`,
              relatedOrderId: order.id,
            },
          });
        }

        return tx.order.findUnique({
          where: { id: order.id },
          include: { items: true },
        });
      },
    );
  }

  /**
   * Status transitions with lock-then-fetch serialization and cancellation reversal
   */
  async transitionStatus(
    user: CurrentUserPayload,
    orderId: string,
    dto: UpdateOrderStatusDto,
  ) {
    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        // 1. Acquire raw PostgreSQL row lock (held for duration of transaction)
        const locked = await tx.$executeRaw`
          SELECT id FROM orders 
          WHERE id = ${orderId}::uuid AND organization_id = ${user.organizationId}::uuid 
          FOR UPDATE;
        `;

        if (locked === 0) {
          throw new NotFoundException('Order not found');
        }

        // 2. Typed fetch using Prisma client (guarantees camelCase @map properties)
        const order = await tx.order.findUniqueOrThrow({
          where: { id: orderId },
          include: { ledgerEntries: true, items: true },
        });

        // 3. Authorization Check
        if (dto.status === OrderStatus.cancelled) {
          if (user.role === 'salesman') {
            if (
              order.salesmanId !== user.membershipId ||
              order.status !== OrderStatus.pending
            ) {
              throw new ForbiddenException(
                'Salesmen can only cancel their own pending orders',
              );
            }
          }
        } else {
          // Forward transitions (approve, process, dispatch, deliver) are Owner-only
          if (user.role !== 'owner') {
            throw new ForbiddenException(
              'Only business owners can advance order fulfillment status',
            );
          }
        }

        // 4. Cancellation Flow
        if (dto.status === OrderStatus.cancelled) {
          if (order.status === OrderStatus.cancelled) {
            return { status: 'already_cancelled', order };
          }
          if (order.status === OrderStatus.delivered) {
            throw new ConflictException(
              'Cannot cancel a delivered order. Initiate a formal Return / Credit Note instead.',
            );
          }

          // Reversal for credit order
          if (order.paymentType === PaymentType.credit) {
            const originalDebit = order.ledgerEntries.find(
              (e) => e.type === LedgerEntryType.debit,
            );

            await tx.ledgerEntry.create({
              data: {
                organizationId: user.organizationId,
                customerId: order.customerId,
                type: LedgerEntryType.credit,
                amount: order.totalAmount,
                description: `Cancellation Reversal - Order ${order.id.slice(0, 8)}`,
                relatedOrderId: order.id,
                reversalOfEntryId: originalDebit?.id || null,
              },
            });

            await tx.customer.update({
              where: { id: order.customerId },
              data: { outstandingBalance: { decrement: order.totalAmount } },
            });
          }

          const updated = await tx.order.update({
            where: { id: order.id },
            data: {
              status: OrderStatus.cancelled,
              cancelledAt: new Date(),
              cancelledReason: dto.reason || 'Cancelled by user',
            },
          });

          return { status: 'cancelled', order: updated };
        }

        // 5. Forward Transition Validations
        this.validateForwardTransition(order.status, dto.status);

        // Atomic inventory decrement on delivery
        if (dto.status === OrderStatus.delivered) {
          for (const item of order.items) {
            const quantity = new Prisma.Decimal(item.quantity);

            const affected = await tx.$executeRaw`
              UPDATE products
              SET stock_quantity = stock_quantity - ${quantity}
              WHERE id = ${item.productId}::uuid
                AND organization_id = ${user.organizationId}::uuid
                AND stock_quantity >= ${quantity};
            `;

            if (affected !== 1) {
              throw new ConflictException(
                `Insufficient stock for product ${item.productId}. Delivery aborted.`,
              );
            }

            await tx.inventoryMovement.create({
              data: {
                organizationId: user.organizationId,
                productId: item.productId,
                type: MovementType.sale_deduction,
                quantityChange: quantity.neg(),
                relatedOrderId: order.id,
                notes: `Delivered order ${order.id.slice(0, 8)}`,
              },
            });
          }
        }

        const updated = await tx.order.update({
          where: { id: order.id },
          data: {
            status: dto.status,
            deliveredAt: dto.status === OrderStatus.delivered ? new Date() : undefined,
          },
        });

        return { status: 'updated', order: updated };
      },
    );
  }

  private validateForwardTransition(
    currentStatus: OrderStatus,
    targetStatus: OrderStatus,
  ) {
    const validSequence: Record<OrderStatus, OrderStatus[]> = {
      pending: [OrderStatus.approved, OrderStatus.cancelled],
      approved: [OrderStatus.processing, OrderStatus.cancelled],
      processing: [OrderStatus.dispatched, OrderStatus.cancelled],
      dispatched: [OrderStatus.delivered, OrderStatus.cancelled],
      delivered: [],
      cancelled: [],
    };

    const allowed = validSequence[currentStatus] || [];
    if (!allowed.includes(targetStatus)) {
      throw new BadRequestException(
        `Invalid status transition from ${currentStatus} to ${targetStatus}`,
      );
    }
  }
}
