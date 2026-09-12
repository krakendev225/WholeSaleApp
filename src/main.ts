import { NestFactory } from '@nestjs/core';
import { ValidationPipe, Logger } from '@nestjs/common';
import { AppModule } from './app.module';

async function bootstrap() {
  const logger = new Logger('Bootstrap');

  // Fail-fast configuration validation
  const requiredEnv = ['DATABASE_URL', 'JWT_SECRET'];
  const missingEnv = requiredEnv.filter((v) => !process.env[v]);
  if (missingEnv.length > 0) {
    logger.error(
      `FATAL: Missing mandatory environment variable(s): ${missingEnv.join(', ')}. Startup aborted.`,
    );
    process.exit(1);
  }

  const app = await NestFactory.create(AppModule);

  // Security response headers middleware
  app.use((req: any, res: any, next: any) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-XSS-Protection', '1; mode=block');
    res.setHeader(
      'Strict-Transport-Security',
      'max-age=31536000; includeSubDomains',
    );
    next();
  });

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
