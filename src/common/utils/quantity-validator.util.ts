import { BadRequestException } from '@nestjs/common';
import { Prisma, ProductUnit } from '@prisma/client';

export function validateQuantityForUnit(
  unit: ProductUnit,
  quantity: Prisma.Decimal,
  fieldName: string,
): void {
  if (quantity.lt(0)) {
    throw new BadRequestException(
      `${fieldName} cannot be negative`,
    );
  }

  if (
    unit !== ProductUnit.kg &&
    !quantity.eq(quantity.round())
  ) {
    throw new BadRequestException(
      `${fieldName} must be a whole number for ${unit}`,
    );
  }

  if (
    unit === ProductUnit.kg &&
    quantity.decimalPlaces() > 3
  ) {
    throw new BadRequestException(
      `${fieldName} can have at most 3 decimal places`,
    );
  }
}
