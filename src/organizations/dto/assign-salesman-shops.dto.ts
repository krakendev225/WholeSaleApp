import {
  ArrayUnique,
  IsArray,
  IsUUID,
} from 'class-validator';

export class AssignSalesmanShopsDto {
  @IsArray()
  @ArrayUnique()
  @IsUUID('4', { each: true })
  customerIds: string[];
}
