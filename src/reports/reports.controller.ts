import { Controller, Get, Query } from '@nestjs/common';
import { ReportsService } from './reports.service';
import { CurrentUser } from '../common/decorators/current-user.decorator';
import { Roles } from '../common/decorators/roles.decorator';
import { OrgRole } from '@prisma/client';

@Roles(OrgRole.owner)
@Controller('reports')
export class ReportsController {
  constructor(private readonly reportsService: ReportsService) {}

  @Get('dashboard')
  getDashboardSummary(@CurrentUser('organizationId') orgId: string) {
    return this.reportsService.getDashboardSummary(orgId);
  }

  @Get('sales-trends')
  getSalesTrends(
    @CurrentUser('organizationId') orgId: string,
    @Query('days') days?: string,
  ) {
    const parsedDays = days ? parseInt(days, 10) : 7;
    return this.reportsService.getSalesTrends(orgId, parsedDays);
  }

  @Get('salesmen')
  getSalesmanLeaderboard(@CurrentUser('organizationId') orgId: string) {
    return this.reportsService.getSalesmanLeaderboard(orgId);
  }
}
