import {
  Controller,
  Get,
  Post,
  Query,
  Param,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { OrganizationsService } from './organizations.service';
import { Public } from '../common/decorators/public.decorator';
import { Roles } from '../common/decorators/roles.decorator';
import { CurrentUser } from '../common/decorators/current-user.decorator';
import { OrgRole } from '@prisma/client';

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
  @HttpCode(HttpStatus.OK)
  @Post('join-code/regenerate')
  regenerateJoinCode(@CurrentUser('organizationId') orgId: string) {
    return this.organizationsService.regenerateJoinCode(orgId);
  }
}
