import 'dotenv/config';
import { z } from 'zod';

const parseUrl = (value: string): URL | null => {
    try {
        return new URL(value);
    } catch {
        return null;
    }
};

const LOCAL_HOSTS = ['localhost', '127.0.0.1', '::1', '[::1]'];
const PLACEHOLDER = /(changeme|change_me|your_|example|xxxx|password123|secret123)/i;

const urlOf = (protocols: string[], label: string) =>
    z
        .string()
        .trim()
        .refine((v) => {
            const url = parseUrl(v);
            return url !== null && protocols.includes(url.protocol);
        }, `Must be a valid ${label} URL`);

const secret = (minLength: number) =>
    z
        .string()
        .min(minLength, `Must be at least ${minLength} characters`)
        .refine((v) => !/\s/.test(v), 'Must not contain whitespace')
        .refine((v) => !/^["']|["']$/.test(v), 'Must not include surrounding quotes')
        .refine((v) => !PLACEHOLDER.test(v), 'Looks like a placeholder value');

const port = z.coerce.number().int().min(1).max(65535);

const envSchema = z
    .object({
        NODE_ENV: z.enum(['development', 'test', 'production']),

        PORT: port.refine((p) => p >= 1024, 'Use an unprivileged port (>= 1024)'),

        FRONTEND_URL: urlOf(['http:', 'https:'], 'HTTP(S)')
            .refine((v) => {
                const url = parseUrl(v);
                return !!url && url.pathname === '/' && !url.search && !url.hash;
            }, 'Must be an origin only (e.g. https://app.example.com), no path/query/hash')
            .transform((v) => new URL(v).origin),

        COOKIE_SAME_SITE: z.enum(['lax', 'strict', 'none']),

        LOG_LEVEL: z.enum(['trace', 'debug', 'info', 'warn', 'error', 'fatal', 'silent']),

        DATABASE_URL: urlOf(['postgres:', 'postgresql:'], 'PostgreSQL').refine((v) => {
            const url = parseUrl(v);
            return (
                !!url &&
                url.username !== '' &&
                url.password !== '' &&
                url.hostname !== '' &&
                url.pathname.length > 1
            );
        }, 'Must include username, password, host and database name'),

        REDIS_URL: urlOf(['redis:', 'rediss:'], 'Redis').refine(
            (v) => !!parseUrl(v)?.hostname,
            'Must include a host',
        ),

        SMTP_HOST: z
            .string()
            .trim()
            .min(1)
            .refine((v) => !v.includes('://') && !/\s/.test(v), 'Must be a bare hostname'),
        SMTP_PORT: port.refine(
            (p) => [25, 465, 587, 2525].includes(p),
            'Must be a standard SMTP port (25, 465, 587, 2525)',
        ),
        SMTP_USER: z.string().trim().email(),
        SMTP_PASS: secret(8),

        CLOUDINARY_CLOUD_NAME: z
            .string()
            .trim()
            .regex(/^[a-z0-9_-]+$/i, 'Invalid Cloudinary cloud name'),
        CLOUDINARY_API_KEY: z
            .string()
            .trim()
            .regex(/^\d{10,20}$/, 'Cloudinary API key must be numeric'),
        CLOUDINARY_API_SECRET: secret(20),

        GOOGLE_CLIENT_ID: z
            .string()
            .trim()
            .regex(
                /^\d+-[a-z0-9]+\.apps\.googleusercontent\.com$/i,
                'Invalid Google client ID format',
            ),
        GOOGLE_CLIENT_SECRET: secret(20).refine(
            (v) => v.startsWith('GOCSPX-'),
            'Google client secret should start with GOCSPX-',
        ),
        GOOGLE_REDIRECT_URI: urlOf(['http:', 'https:'], 'HTTP(S)').refine((v) => {
            const url = parseUrl(v);
            return !!url && !url.search && !url.hash;
        }, 'Must not contain query string or hash'),

        OTP_HASH_SECRET: z
            .string()
            .refine((v) => Buffer.byteLength(v, 'utf8') >= 32, 'Must be at least 32 bytes')
            .refine(
                (v) => /^[A-Za-z0-9+/_=-]+$/.test(v),
                'Must be hex/base64 (generate with: openssl rand -hex 48)',
            )
            .refine((v) => new Set(v).size >= 10, 'Secret has too little variety'),

        OUTBOX_ENCRYPTION_KEY_V1: z
            .string()
            .regex(
                /^[a-f0-9]{64}$/i,
                'Must be a 32-byte hexadecimal key (generate with: openssl rand -hex 32)',
            ),
    })

    .superRefine((env, ctx) => {
        const issue = (path: keyof typeof env, message: string) =>
            ctx.addIssue({ code: 'custom', path: [path], message });

        const frontend = parseUrl(env.FRONTEND_URL);
        const redirect = parseUrl(env.GOOGLE_REDIRECT_URI);
        const db = parseUrl(env.DATABASE_URL);
        const redis = parseUrl(env.REDIS_URL);

        if (!frontend || !redirect || !db || !redis) return;

        if (env.COOKIE_SAME_SITE === 'none' && frontend.protocol !== 'https:') {
            issue('COOKIE_SAME_SITE', 'SameSite=none requires FRONTEND_URL to use HTTPS');
        }

        if (frontend.protocol === 'http:' && !LOCAL_HOSTS.includes(frontend.hostname)) {
            issue('FRONTEND_URL', 'HTTP is only allowed for localhost');
        }
        if (redirect.protocol === 'http:' && !LOCAL_HOSTS.includes(redirect.hostname)) {
            issue('GOOGLE_REDIRECT_URI', 'HTTP is only allowed for localhost');
        }

        if (env.NODE_ENV !== 'production') return;

        if (frontend.protocol !== 'https:') {
            issue('FRONTEND_URL', 'Must use HTTPS in production');
        }
        if (redirect.protocol !== 'https:') {
            issue('GOOGLE_REDIRECT_URI', 'Must use HTTPS in production');
        }
        if (LOCAL_HOSTS.includes(db.hostname)) {
            issue('DATABASE_URL', 'Must not point to localhost in production');
        }
        if (PLACEHOLDER.test(db.password)) {
            issue('DATABASE_URL', 'Database password looks like a placeholder');
        }
        if (LOCAL_HOSTS.includes(redis.hostname)) {
            issue('REDIS_URL', 'Must not point to localhost in production');
        }
        if (redis.protocol !== 'rediss:') {
            issue('REDIS_URL', 'Use rediss:// (TLS) in production');
        }
        if (env.LOG_LEVEL === 'trace' || env.LOG_LEVEL === 'debug') {
            issue('LOG_LEVEL', 'trace/debug is not allowed in production');
        }
    });

const result = envSchema.safeParse(process.env);

if (!result.success) {
    const errors = result.error.issues
        .map((issue) => `  - ${issue.path.join('.')}: ${issue.message}`)
        .join('\n');

    console.error(`Invalid environment configuration:\n${errors}`);
    process.exit(1);
}

export const env = Object.freeze(result.data);
export type Env = typeof env;
