import {
  Controller,
  Get,
  Post,
  Patch,
  Body,
  Param,
  Query,
} from '@nestjs/common';
import { OrdersService } from './orders.service';
import { OrderSyncService } from './order-sync.service';
import {
  CreateOrderDto,
  SyncOrdersBatchDto,
  UpdateOrderStatusDto,
} from './dto/order.dto';
import { CurrentUser, CurrentUserPayload } from '../common/decorators/current-user.decorator';
import { OrderStatus } from '@prisma/client';

@Controller('orders')
export class OrdersController {
  constructor(
    private readonly ordersService: OrdersService,
    private readonly orderSyncService: OrderSyncService,
  ) {}

  @Get()
  findAll(
    @CurrentUser() user: CurrentUserPayload,
    @Query('status') status?: OrderStatus,
  ) {
    return this.ordersService.findAll(user, status);
  }

  @Get(':id')
  findOne(
    @CurrentUser() user: CurrentUserPayload,
    @Param('id') id: string,
  ) {
    return this.ordersService.findOne(user, id);
  }

  @Post()
  create(
    @CurrentUser() user: CurrentUserPayload,
    @Body() dto: CreateOrderDto,
  ) {
    return this.ordersService.create(user, dto);
  }

  @Post('sync')
  syncBatch(
    @CurrentUser() user: CurrentUserPayload,
    @Body() dto: SyncOrdersBatchDto,
  ) {
    return this.orderSyncService.syncBatch(
      user.organizationId,
      user.membershipId,
      dto,
    );
  }

  @Patch(':id/status')
  updateStatus(
    @CurrentUser() user: CurrentUserPayload,
    @Param('id') id: string,
    @Body() dto: UpdateOrderStatusDto,
  ) {
    return this.ordersService.transitionStatus(user, id, dto);
  }
}
