import {
  Injectable,
  BadRequestException,
  ConflictException,
  NotFoundException,
} from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { TenantPrismaService } from '../prisma/tenant-prisma.service';
import { CreateProductDto, AdjustStockDto } from './dto/product.dto';
import { MovementType, ProductUnit } from '@prisma/client';
import { validateQuantityForUnit } from '../common/utils/quantity-validator.util';

@Injectable()
export class ProductsService {
  constructor(private readonly tenantPrisma: TenantPrismaService) {}

  async findAll(orgId: string, category?: string) {
    return this.tenantPrisma.runInTenantContext(orgId, async (tx) => {
      const where: Prisma.ProductWhereInput = { organizationId: orgId };
      if (category && category !== 'All') {
        where.category = category;
      }
      return tx.product.findMany({
        where,
        orderBy: { name: 'asc' },
      });
    });
  }

  async findOne(orgId: string, id: string) {
    return this.tenantPrisma.runInTenantContext(orgId, async (tx) => {
      const product = await tx.product.findUnique({
        where: { id },
        include: {
          movements: {
            orderBy: { createdAt: 'desc' },
            take: 20,
          },
        },
      });
      if (!product || product.organizationId !== orgId) {
        throw new NotFoundException('Product not found');
      }
      return product;
    });
  }

  async create(orgId: string, dto: CreateProductDto) {
    return this.tenantPrisma.runInTenantContext(orgId, async (tx) => {
      const existing = await tx.product.findUnique({
        where: {
          organizationId_sku: {
            organizationId: orgId,
            sku: dto.sku,
          },
        },
      });

      if (existing) {
        throw new ConflictException(`Product with SKU ${dto.sku} already exists`);
      }

      const unit = dto.unit ?? ProductUnit.piece;

      const stockQuantity = new Prisma.Decimal(
        dto.stockQuantity ?? 0,
      );

      const reorderLevel = new Prisma.Decimal(
        dto.reorderLevel ?? 0,
      );

      validateQuantityForUnit(
        unit,
        stockQuantity,
        'Stock quantity',
      );

      validateQuantityForUnit(
        unit,
        reorderLevel,
        'Reorder level',
      );

      const product = await tx.product.create({
        data: {
          organizationId: orgId,
          sku: dto.sku,
          name: dto.name,
          category: dto.category,
          unit,
          unitPrice: new Prisma.Decimal(dto.unitPrice),
          stockQuantity,
          reorderLevel,
        },
      });

      if (dto.stockQuantity && dto.stockQuantity > 0) {
        await tx.inventoryMovement.create({
          data: {
            organizationId: orgId,
            productId: product.id,
            type: MovementType.restock,
            quantityChange: stockQuantity,
            notes: 'Initial stock intake on creation',
          },
        });
      }

      return product;
    });
  }

  async adjustStock(orgId: string, id: string, dto: AdjustStockDto) {
    return this.tenantPrisma.runInTenantContext(orgId, async (tx) => {
      const product = await tx.product.findUnique({ where: { id } });
      if (!product || product.organizationId !== orgId) {
        throw new NotFoundException('Product not found');
      }

      const quantityChange = new Prisma.Decimal(dto.quantityChange);

      validateQuantityForUnit(
        product.unit,
        quantityChange.abs(),
        'Quantity change',
      );

      const newStock = product.stockQuantity.add(quantityChange);
      if (newStock.lt(0)) {
        throw new ConflictException(
          `Insufficient stock. Current stock: ${product.stockQuantity}`,
        );
      }

      const updated = await tx.product.update({
        where: { id },
        data: { stockQuantity: newStock },
      });

      await tx.inventoryMovement.create({
        data: {
          organizationId: orgId,
          productId: id,
          type:
            dto.quantityChange > 0
              ? MovementType.restock
              : MovementType.adjustment,
          quantityChange: quantityChange,
          notes: dto.notes || 'Manual stock adjustment',
        },
      });

      return updated;
    });
  }
}
