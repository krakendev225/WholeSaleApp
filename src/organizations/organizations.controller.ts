import {
  Controller,
  Get,
  Post,
  Patch,
  Body,
  Query,
  Param,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { OrganizationsService } from './organizations.service';
import { Public } from '../common/decorators/public.decorator';
import { Roles } from '../common/decorators/roles.decorator';
import { CurrentUser, CurrentUserPayload } from '../common/decorators/current-user.decorator';
import { OrgRole } from '@prisma/client';
import { AssignSalesmanShopsDto } from './dto/assign-salesman-shops.dto';
import { UpdateSalesmanTargetDto } from './dto/update-salesman-target.dto';
import { UpdateSalesmanAreaDto } from './dto/update-salesman-area.dto';

@Controller('organizations')
export class OrganizationsController {
  constructor(private readonly organizationsService: OrganizationsService) {}

  @Public()
  @Throttle({ default: { limit: 15, ttl: 60000 } }) // 15 lookup attempts per minute per IP
  @Get('lookup')
  lookup(@Query('code') code: string) {
    return this.organizationsService.lookupByJoinCode(code);
  }

  @Roles(OrgRole.owner)
  @Get('me')
  getMyOrganization(@CurrentUser('organizationId') orgId: string) {
    return this.organizationsService.getMyOrganization(orgId);
  }

  @Roles(OrgRole.owner)
  @Get('members')
  getMembers(@CurrentUser('organizationId') orgId: string) {
    return this.organizationsService.getMembers(orgId);
  }

  @Roles(OrgRole.owner)
  @Get('members/:membershipId/stats')
  getMemberStats(
    @CurrentUser('organizationId') orgId: string,
    @Param('membershipId') membershipId: string,
  ) {
    return this.organizationsService.getMemberStats(orgId, membershipId);
  }

  @Roles(OrgRole.owner)
  @Patch('members/:membershipId/shops')
  assignSalesmanShops(
    @CurrentUser() user: CurrentUserPayload,
    @Param('membershipId') membershipId: string,
    @Body() dto: AssignSalesmanShopsDto,
  ) {
    return this.organizationsService.assignSalesmanShops(
      user,
      membershipId,
      dto,
    );
  }

  @Roles(OrgRole.owner)
  @Patch('members/:membershipId/target')
  updateSalesmanTarget(
    @CurrentUser() user: CurrentUserPayload,
    @Param('membershipId') membershipId: string,
    @Body() dto: UpdateSalesmanTargetDto,
  ) {
    return this.organizationsService.updateSalesmanTarget(
      user,
      membershipId,
      dto.monthlyTarget,
    );
  }

  @Roles(OrgRole.owner)
  @Patch('members/:membershipId/area')
  updateSalesmanArea(
    @CurrentUser() user: CurrentUserPayload,
    @Param('membershipId') membershipId: string,
    @Body() dto: UpdateSalesmanAreaDto,
  ) {
    return this.organizationsService.updateSalesmanArea(
      user,
      membershipId,
      dto.area,
    );
  }

  @Roles(OrgRole.owner)
  @HttpCode(HttpStatus.OK)
  @Post('join-code/regenerate')
  regenerateJoinCode(@CurrentUser('organizationId') orgId: string) {
    return this.organizationsService.regenerateJoinCode(orgId);
  }
}


