import { Injectable } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from './prisma.service';

@Injectable()
export class TenantPrismaService {
  constructor(private readonly prisma: PrismaService) {}

  /**
   * Runs queries within an isolated, interactive transaction where
   * PostgreSQL session variable `app.current_org_id` is scoped locally.
   * This guarantees multi-tenant RLS enforcement across connection pooling.
   */
  async runInTenantContext<T>(
    orgId: string,
    callback: (tx: Prisma.TransactionClient) => Promise<T>,
  ): Promise<T> {
    return this.prisma.$transaction(async (tx) => {
      // Set the transaction-scoped config parameter (third arg = true means local to transaction)
      await tx.$executeRawUnsafe(
        `SELECT set_config('app.current_org_id', $1, true)`,
        orgId,
      );
      return callback(tx);
    });
  }
}
