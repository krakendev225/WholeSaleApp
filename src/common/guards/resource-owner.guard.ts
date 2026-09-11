import {
  Injectable,
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  NotFoundException,
} from '@nestjs/common';
import { TenantPrismaService } from '../../prisma/tenant-prisma.service';
import { CurrentUserPayload } from '../decorators/current-user.decorator';

@Injectable()
export class ResourceOwnerGuard implements CanActivate {
  constructor(private readonly tenantPrisma: TenantPrismaService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest();
    const user = request.user as CurrentUserPayload;

    if (!user) {
      return false;
    }

    // Business Owners have access to all resources within their organization
    if (user.role === 'owner') {
      return true;
    }

    // For Salesmen: enforce route scoping on customer resources
    const customerId = request.params.customerId || request.params.id;
    if (customerId) {
      const customer = await this.tenantPrisma.runInTenantContext(
        user.organizationId,
        (tx) =>
          tx.customer.findUnique({
            where: { id: customerId },
            select: {
              assignedSalesmanId: true,
              organizationId: true,
            },
          }),
      );

      if (!customer || customer.organizationId !== user.organizationId) {
        throw new NotFoundException('Customer not found in organization');
      }

      if (customer.assignedSalesmanId !== user.membershipId) {
        throw new ForbiddenException(
          'Salesman cannot access customers outside their assigned route',
        );
      }
    }

    return true;
  }
}
