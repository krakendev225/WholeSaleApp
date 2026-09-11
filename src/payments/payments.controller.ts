import {
  Controller,
  Get,
  Post,
  Body,
} from '@nestjs/common';
import { PaymentsService } from './payments.service';
import {
  CreatePaymentDto,
  SyncPaymentsBatchDto,
} from './dto/payment.dto';
import { CurrentUser, CurrentUserPayload } from '../common/decorators/current-user.decorator';

@Controller('payments')
export class PaymentsController {
  constructor(private readonly paymentsService: PaymentsService) {}

  @Get()
  findAll(@CurrentUser() user: CurrentUserPayload) {
    return this.paymentsService.findAll(user);
  }

  @Post()
  create(
    @CurrentUser() user: CurrentUserPayload,
    @Body() dto: CreatePaymentDto,
  ) {
    return this.paymentsService.create(user, dto);
  }

  @Post('sync')
  syncBatch(
    @CurrentUser() user: CurrentUserPayload,
    @Body() dto: SyncPaymentsBatchDto,
  ) {
    return this.paymentsService.syncBatch(
      user.organizationId,
      user.membershipId,
      dto,
    );
  }
}
