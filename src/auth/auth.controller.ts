import {
  Controller,
  Post,
  Body,
  UseGuards,
  HttpCode,
  HttpStatus,
  Param,
} from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { AuthService } from './auth.service';
import {
  RegisterOwnerDto,
  RegisterSalesmanDto,
  LoginDto,
  RefreshTokenDto,
  SwitchOrgDto,
  ResetPasswordDto,
} from './dto/auth.dto';
import { Public } from '../common/decorators/public.decorator';
import { CurrentUser, CurrentUserPayload } from '../common/decorators/current-user.decorator';
import { Roles } from '../common/decorators/roles.decorator';
import { OrgRole } from '@prisma/client';

@Controller('auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @Public()
  @Post('register/owner')
  registerOwner(@Body() dto: RegisterOwnerDto) {
    return this.authService.registerOwner(dto);
  }

  @Public()
  @Throttle({ default: { limit: 10, ttl: 60000 } }) // 10 attempts per minute per IP
  @Post('register/salesman')
  registerSalesman(@Body() dto: RegisterSalesmanDto) {
    return this.authService.registerSalesman(dto);
  }

  @Public()
  @Throttle({ default: { limit: 5, ttl: 900000 } }) // 5 attempts per 15 minutes
  @HttpCode(HttpStatus.OK)
  @Post('login')
  login(@Body() dto: LoginDto) {
    return this.authService.login(dto);
  }

  @Public()
  @HttpCode(HttpStatus.OK)
  @Post('refresh')
  refresh(@Body() dto: RefreshTokenDto) {
    return this.authService.refreshToken(dto);
  }

  @HttpCode(HttpStatus.OK)
  @Post('logout')
  logout(@Body() dto: RefreshTokenDto) {
    return this.authService.logout(dto.refreshToken);
  }

  @HttpCode(HttpStatus.OK)
  @Post('switch-org')
  switchOrganization(
    @CurrentUser('userId') userId: string,
    @Body() dto: SwitchOrgDto,
  ) {
    return this.authService.switchOrganization(userId, dto);
  }

  @Roles(OrgRole.owner)
  @HttpCode(HttpStatus.OK)
  @Post('members/:id/reset-password')
  resetMemberPassword(
    @CurrentUser('organizationId') orgId: string,
    @Param('id') membershipId: string,
    @Body() dto: ResetPasswordDto,
  ) {
    return this.authService.resetMemberPassword(orgId, membershipId, dto);
  }
}
