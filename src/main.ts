import { NestFactory } from '@nestjs/core';
import { ValidationPipe, Logger } from '@nestjs/common';
import { AppModule } from './app.module';

async function bootstrap() {
  const logger = new Logger('Bootstrap');
  const app = await NestFactory.create(AppModule);

  // Global Route Prefix for client sideload versioning safety
  app.setGlobalPrefix('api/v1', {
    exclude: ['health'], // Unauthenticated health probe on /health
  });

  // Strict Request Body Validation and Decimal/Number transformation
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
    }),
  );

  // Enable CORS for mobile and web clients
  app.enableCors();

  const port = process.env.PORT || 3000;
  await app.listen(port);
  logger.log(`WholesaleHub API running on port ${port} with prefix /api/v1`);
}
bootstrap();
