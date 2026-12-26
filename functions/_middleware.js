// File: functions/_middleware.js

const CSP = [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://static.cloudflareinsights.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data: https:",
    "connect-src 'self' https://cloudflareinsights.com",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'"
].join('; ');

const STATIC_CSP = [
    "default-src 'self'",
    "script-src 'none'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'"
].join('; ');

export async function onRequest(context) {
    const { request, next, env } = context;
    const rawPathname = new URL(request.url).pathname;
    const pathname = rawPathname.length > 1 && rawPathname.endsWith('/')
        ? rawPathname.slice(0, -1)
        : rawPathname;

    // Never expose internal helper modules under /_lib
    if (pathname === '/_lib' || pathname.startsWith('/_lib/')) {
        return new Response(JSON.stringify({ error: 'Not found.' }), {
            status: 404,
            headers: {
                'Content-Type': 'application/json; charset=utf-8',
                'Cache-Control': 'no-store',
                'X-Content-Type-Options': 'nosniff'
            }
        });
    }

    const isApi = pathname.startsWith('/api/');
    const isRoboticsPage = pathname === '/robotics' || pathname.startsWith('/robotics/');

    try {
        const response = await next();
        if (response.status === 101) return response;

        const headers = new Headers(response.headers);
        const contentType = headers.get('Content-Type') || '';

        if (isRoboticsPage && contentType.includes('text/html')) {
            headers.set('Content-Security-Policy', CSP);
        } else if (!isApi && !isRoboticsPage && contentType.includes('text/html')) {
            headers.set('Content-Security-Policy', STATIC_CSP);
        }
        headers.set('X-Content-Type-Options', 'nosniff');
        headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
        headers.set('X-Frame-Options', 'DENY');
        // Force HTTPS on every future visit so session tokens never travel in cleartext.
        headers.set('Strict-Transport-Security', 'max-age=31536000');
        headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
        if (isApi && !headers.has('Cache-Control')) {
            headers.set('Cache-Control', 'no-store');
        }

        const body = [204, 205, 304].includes(response.status) ? null : response.body;
        return new Response(body, {
            status: response.status,
            statusText: response.statusText,
            headers
        });
    } catch (err) {
        console.error('Unhandled middleware error:', err?.message || err);
        if (isApi) {
            const payload = { error: 'Server error. Check Cloudflare Pages logs and secrets.' };
            // Only expose internal error text when explicitly enabled (e.g. in a Preview
            // environment). In production it can reveal secret names / config state.
            if (env?.DEBUG_ERRORS === 'true') {
                payload.debug = String(err?.message || err);
            }
            return new Response(JSON.stringify(payload), {
                status: 500,
                headers: {
                    'Content-Type': 'application/json; charset=utf-8',
                    'Cache-Control': 'no-store',
                    'X-Content-Type-Options': 'nosniff'
                }
            });
        }
        throw err;
    }
}
