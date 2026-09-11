import {
  IsUUID,
  IsNotEmpty,
  IsNumber,
  Min,
  IsOptional,
  IsString,
  IsDateString,
  IsArray,
  ValidateNested,
} from 'class-validator';
import { Type } from 'class-transformer';

export class CreatePaymentDto {
  @IsUUID()
  @IsNotEmpty()
  customerId: string;

  @IsNumber({ maxDecimalPlaces: 2 })
  @Min(0.01)
  @Type(() => Number)
  amount: number;

  @IsOptional()
  @IsString()
  method?: string; // cash, bank_transfer, jazzcash, easypaisa

  @IsOptional()
  @IsString()
  notes?: string;
}

export class SyncPaymentDto {
  @IsUUID()
  @IsNotEmpty()
  id: string; // Client-generated UUID

  @IsUUID()
  @IsNotEmpty()
  customerId: string;

  @IsNumber({ maxDecimalPlaces: 2 })
  @Min(0.01)
  @Type(() => Number)
  amount: number;

  @IsOptional()
  @IsString()
  method?: string;

  @IsOptional()
  @IsString()
  notes?: string;

  @IsDateString()
  createdAt: string;
}

export class SyncPaymentsBatchDto {
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => SyncPaymentDto)
  payments: SyncPaymentDto[];
}
