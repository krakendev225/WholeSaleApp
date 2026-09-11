import {
  Injectable,
  ConflictException,
  NotFoundException,
} from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { TenantPrismaService } from '../prisma/tenant-prisma.service';
import { CreateProductDto, AdjustStockDto } from './dto/product.dto';
import { MovementType } from '@prisma/client';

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

      const product = await tx.product.create({
        data: {
          organizationId: orgId,
          sku: dto.sku,
          name: dto.name,
          category: dto.category,
          unitPrice: new Prisma.Decimal(dto.unitPrice),
          stockQuantity: dto.stockQuantity || 0,
          reorderLevel: dto.reorderLevel || 0,
        },
      });

      if (dto.stockQuantity && dto.stockQuantity > 0) {
        await tx.inventoryMovement.create({
          data: {
            organizationId: orgId,
            productId: product.id,
            type: MovementType.restock,
            quantityChange: dto.stockQuantity,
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

      const newStock = product.stockQuantity + dto.quantityChange;
      if (newStock < 0) {
        throw new ConflictException('Adjustment would reduce stock below zero');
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
          quantityChange: dto.quantityChange,
          notes: dto.notes || 'Manual stock adjustment',
        },
      });

      return updated;
    });
  }
}
