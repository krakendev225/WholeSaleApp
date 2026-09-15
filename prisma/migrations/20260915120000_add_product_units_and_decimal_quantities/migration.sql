-- CreateEnum
CREATE TYPE "ProductUnit" AS ENUM ('piece', 'box', 'carton', 'kg');

-- AlterTable
ALTER TABLE "products" ADD COLUMN "unit" "ProductUnit" NOT NULL DEFAULT 'piece',
ALTER COLUMN "stock_quantity" SET DATA TYPE DECIMAL(12,3),
ALTER COLUMN "stock_quantity" SET DEFAULT 0,
ALTER COLUMN "reorder_level" SET DATA TYPE DECIMAL(12,3),
ALTER COLUMN "reorder_level" SET DEFAULT 0;

-- AlterTable
ALTER TABLE "order_items" ALTER COLUMN "quantity" SET DATA TYPE DECIMAL(12,3);

-- AlterTable
ALTER TABLE "inventory_movements" ALTER COLUMN "quantity_change" SET DATA TYPE DECIMAL(12,3);
