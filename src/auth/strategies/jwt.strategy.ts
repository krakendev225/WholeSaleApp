import { Injectable, UnauthorizedException } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { ExtractJwt, Strategy } from 'passport-jwt';
import { CurrentUserPayload } from '../../common/decorators/current-user.decorator';

export interface JwtPayload {
  sub: string;
  phone: string;
  orgId: string;
  membershipId: string;
  role: 'owner' | 'salesman';
}

@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy) {
  constructor() {
    super({
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      ignoreExpiration: false,
      secretOrKey: process.env.JWT_SECRET!,
    });
  }

  async validate(payload: JwtPayload): Promise<CurrentUserPayload> {
    if (!payload.sub || !payload.orgId) {
      throw new UnauthorizedException('Invalid token claims');
    }

    return {
      userId: payload.sub,
      phone: payload.phone,
      organizationId: payload.orgId,
      membershipId: payload.membershipId,
      role: payload.role,
    };
  }
}
