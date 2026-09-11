import { Module } from '@nestjs/common';
import { OrdersService } from './orders.service';
import { OrderSyncService } from './order-sync.service';
import { OrdersController } from './orders.controller';

@Module({
  controllers: [OrdersController],
  providers: [OrdersService, OrderSyncService],
  exports: [OrdersService, OrderSyncService],
})
export class OrdersModule {}
