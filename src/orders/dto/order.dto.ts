import {
  IsString,
  IsNotEmpty,
  IsEnum,
  IsArray,
  ValidateNested,
  IsNumber,
  IsInt,
  Min,
  IsUUID,
  IsOptional,
  IsDateString,
} from 'class-validator';
import { Type } from 'class-transformer';
import { PaymentType, OrderStatus } from '@prisma/client';

export class OrderItemInputDto {
  @IsUUID()
  @IsNotEmpty()
  productId: string;

  @IsNumber({ maxDecimalPlaces: 3 })
  @Min(0.001)
  @Type(() => Number)
  quantity: number;
}

export class CreateOrderDto {
  @IsUUID()
  @IsNotEmpty()
  customerId: string;

  @IsEnum(PaymentType)
  paymentType: PaymentType;

  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => OrderItemInputDto)
  items: OrderItemInputDto[];
}

export class SyncOrderItemDto {
  @IsUUID()
  @IsNotEmpty()
  productId: string;

  @IsNumber({ maxDecimalPlaces: 3 })
  @Min(0.001)
  @Type(() => Number)
  quantity: number;
}

export class SyncOrderDto {
  @IsUUID()
  @IsNotEmpty()
  id: string; // Client-generated UUID for offline idempotency

  @IsUUID()
  @IsNotEmpty()
  customerId: string;

  @IsEnum(PaymentType)
  paymentType: PaymentType;

  @IsDateString()
  createdAt: string;

  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => SyncOrderItemDto)
  items: SyncOrderItemDto[];
}

export class SyncOrdersBatchDto {
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => SyncOrderDto)
  orders: SyncOrderDto[];
}

export class UpdateOrderStatusDto {
  @IsEnum(OrderStatus)
  status: OrderStatus;

  @IsOptional()
  @IsString()
  reason?: string;
}
