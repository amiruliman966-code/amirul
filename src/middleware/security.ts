import { Request, Response, NextFunction } from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import { config } from '../config/environment';
import { idsService } from '../ids/ids.service';
import { logger } from '../utils/logger';
import { SecurityEventType, SeverityLevel } from '../types';

/**
 * Security headers middleware
 */
export const securityHeaders = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:', 'https:'],
    },
  },
  hsts: {
    maxAge: 31536000, // 1 year
    includeSubDomains: true,
    preload: true,
  },
  xContentTypeOptions: {},
  xFrameOptions: { action: 'deny' },
  xXssProtection: {},
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
});

/**
 * CORS configuration middleware
 */
export const corsConfig = cors({
  origin: config.cors.origins,
  credentials: config.cors.credentials,
  optionsSuccessStatus: 200,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
});

/**
 * General rate limiting
 */
export const generalRateLimit = rateLimit({
  windowMs: config.rateLimit.windowMs,
  max: config.rateLimit.maxRequests,
  message: 'Too many requests from this IP, please try again later.',
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req: any) => req.ip || req.connection.remoteAddress,
  skip: (req: any) => config.isDevelopment,
});

/**
 * Login rate limiting (stricter)
 */
export const loginRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5,
  message: 'Too many login attempts, please try again later.',
  skipSuccessfulRequests: true,
  keyGenerator: (req: any) => req.body?.email || req.ip,
});

/**
 * Request context middleware
 */
export const requestContext = (req: Request, res: Response, next: NextFunction) => {
  const ipAddress = (req.ip || req.connection.remoteAddress || 'unknown').split(':').pop() || 'unknown';
  const userAgent = req.headers['user-agent'] || 'unknown';

  // Attach context to request
  (req as any).context = {
    userId: (req as any).user?.id,
    ipAddress,
    userAgent,
    timestamp: new Date(),
    path: req.path,
    method: req.method,
  };

  next();
};

/**
 * IP blocking middleware
 */
export const ipBlockingMiddleware = async (
  req: Request,
  res: Response,
  next: NextFunction
) => {
  const ipAddress = (req.ip || req.connection.remoteAddress || 'unknown').split(':').pop() || 'unknown';

  if (idsService.isIPBlocked(ipAddress)) {
    logger.warn('Blocked request from blacklisted IP', { ipAddress });
    return res.status(403).json({
      success: false,
      error: {
        code: 'IP_BLOCKED',
        message: 'Your IP address has been temporarily blocked due to suspicious activity.',
      },
    });
  }

  next();
};

/**
 * Rate limit check with IDS logging
 */
export const rateLimitCheckMiddleware = async (
  req: Request,
  res: Response,
  next: NextFunction
) => {
  const context = (req as any).context;
  const key = `${context.ipAddress}:${req.path}`;

  const isRateLimited = await idsService.checkRateLimit(key);

  if (isRateLimited) {
    await idsService.logSecurityEvent(
      SecurityEventType.RATE_LIMIT_EXCEEDED,
      context,
      SeverityLevel.MEDIUM,
      `Rate limit exceeded for ${req.path}`,
      { key }
    );

    return res.status(429).json({
      success: false,
      error: {
        code: 'RATE_LIMIT_EXCEEDED',
        message: 'Too many requests. Please try again later.',
      },
    });
  }

  next();
};

/**
 * Input validation middleware
 */
export const validateInput = (req: Request, res: Response, next: NextFunction) => {
  // Basic XSS prevention - sanitize input
  const sanitizeValue = (value: any): any => {
    if (typeof value === 'string') {
      return value
        .replace(/[<>]/g, '') // Remove angle brackets
        .replace(/javascript:/gi, '') // Remove javascript protocol
        .slice(0, 1000); // Limit length
    }
    if (typeof value === 'object' && value !== null) {
      return Object.entries(value).reduce((acc, [key, val]) => {
        acc[key] = sanitizeValue(val);
        return acc;
      }, {} as Record<string, any>);
    }
    return value;
  };

  req.body = sanitizeValue(req.body);
  req.query = sanitizeValue(req.query);
  req.params = sanitizeValue(req.params);

  next();
};

/**
 * Error handling middleware
 */
export const errorHandler = (
  err: any,
  req: Request,
  res: Response,
  next: NextFunction
) => {
  const context = (req as any).context;
  
  logger.error('Unhandled error', {
    message: err.message,
    stack: err.stack,
    path: req.path,
    method: req.method,
    ipAddress: context?.ipAddress,
  });

  // Log potential security incident if it's an auth error
  if (err.message?.includes('Unauthorized') || err.status === 401) {
    idsService.logSecurityEvent(
      SecurityEventType.UNAUTHORIZED_ACCESS,
      context,
      SeverityLevel.MEDIUM,
      `Unauthorized access attempt: ${err.message}`
    ).catch((e) => logger.error('Failed to log security event', { error: e }));
  }

  const statusCode = err.status || 500;
  const message = config.isProduction ? 'Internal server error' : err.message;

  res.status(statusCode).json({
    success: false,
    error: {
      code: err.code || 'INTERNAL_ERROR',
      message,
      ...(config.isDevelopment && { details: err.stack }),
    },
    timestamp: new Date(),
  });
};

/**
 * Apply all security middleware
 */
export const applySecurityMiddleware = (app: any) => {
  app.use(securityHeaders);
  app.use(corsConfig);
  app.use(requestContext);
  app.use(ipBlockingMiddleware);
  app.use(validateInput);
  app.use(rateLimitCheckMiddleware);
  app.use(generalRateLimit);
};
