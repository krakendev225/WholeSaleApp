import { IsOptional, IsString, MaxLength } from 'class-validator';

export class UpdateSalesmanAreaDto {
  @IsOptional()
  @IsString()
  @MaxLength(100)
  area?: string;
}
