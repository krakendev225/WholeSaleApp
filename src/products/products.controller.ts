import {
  Controller,
  Get,
  Post,
  Body,
  Param,
  Query,
} from '@nestjs/common';
import { ProductsService } from './products.service';
import { CreateProductDto, AdjustStockDto } from './dto/product.dto';
import { CurrentUser } from '../common/decorators/current-user.decorator';
import { Roles } from '../common/decorators/roles.decorator';
import { OrgRole } from '@prisma/client';

@Controller('products')
export class ProductsController {
  constructor(private readonly productsService: ProductsService) {}

  @Get()
  findAll(
    @CurrentUser('organizationId') orgId: string,
    @Query('category') category?: string,
  ) {
    return this.productsService.findAll(orgId, category);
  }

  @Get(':id')
  findOne(
    @CurrentUser('organizationId') orgId: string,
    @Param('id') id: string,
  ) {
    return this.productsService.findOne(orgId, id);
  }

  @Roles(OrgRole.owner)
  @Post()
  create(
    @CurrentUser('organizationId') orgId: string,
    @Body() dto: CreateProductDto,
  ) {
    return this.productsService.create(orgId, dto);
  }

  @Roles(OrgRole.owner)
  @Post(':id/adjust-stock')
  adjustStock(
    @CurrentUser('organizationId') orgId: string,
    @Param('id') id: string,
    @Body() dto: AdjustStockDto,
  ) {
    return this.productsService.adjustStock(orgId, id, dto);
  }
}
