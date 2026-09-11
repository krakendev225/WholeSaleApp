import {
  Controller,
  Get,
  Post,
  Body,
  Param,
  UseGuards,
} from '@nestjs/common';
import { CustomersService } from './customers.service';
import { CreateCustomerDto } from './dto/customer.dto';
import { CurrentUser, CurrentUserPayload } from '../common/decorators/current-user.decorator';
import { ResourceOwnerGuard } from '../common/guards/resource-owner.guard';

@Controller('customers')
export class CustomersController {
  constructor(private readonly customersService: CustomersService) {}

  @Get()
  findAll(@CurrentUser() user: CurrentUserPayload) {
    return this.customersService.findAll(user);
  }

  @UseGuards(ResourceOwnerGuard)
  @Get(':id')
  findOne(
    @CurrentUser() user: CurrentUserPayload,
    @Param('id') id: string,
  ) {
    return this.customersService.findOne(user, id);
  }

  @UseGuards(ResourceOwnerGuard)
  @Get(':id/ledger')
  getLedger(
    @CurrentUser() user: CurrentUserPayload,
    @Param('id') id: string,
  ) {
    return this.customersService.getLedger(user, id);
  }

  @Post()
  create(
    @CurrentUser() user: CurrentUserPayload,
    @Body() dto: CreateCustomerDto,
  ) {
    return this.customersService.create(user, dto);
  }
}
