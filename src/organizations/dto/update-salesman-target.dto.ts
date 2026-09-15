import { IsNumber, Min } from 'class-validator';

export class UpdateSalesmanTargetDto {
  @IsNumber()
  @Min(0)
  monthlyTarget: number;
}
