import dns from 'node:dns/promises';
import fetch from 'node-fetch';
import ipMatch from 'ip-matching';
import { forwardFetchResponse } from '../util.js';

const ALLOWED_PROTOCOLS = ['http:', 'https:'];

const PRIVATE_IP_RANGES = [
    ipMatch.getMatch('127.0.0.0/8'),
    ipMatch.getMatch('10.0.0.0/8'),
    ipMatch.getMatch('172.16.0.0/12'),
    ipMatch.getMatch('192.168.0.0/16'),
    ipMatch.getMatch('169.254.0.0/16'),
    ipMatch.getMatch('::1/128'),
    ipMatch.getMatch('fc00::/7'),
    ipMatch.getMatch('fe80::/10'),
];

/**
 * Checks if a given IP address falls within a private/reserved range.
 * @param {string} address IP address to check
 * @returns {boolean} True if the address is private
 */
function isPrivateIp(address) {
    return PRIVATE_IP_RANGES.some(range => range.matches(address));
}

/**
 * Middleware to proxy requests to a different domain
 * @param {import('express').Request} req Express request object
 * @param {import('express').Response} res Express response object
 */
export default async function corsProxyMiddleware(req, res) {
    const url = req.params.url; // get the url from the request path

    // Validate URL format and protocol
    let parsedUrl;
    try {
        parsedUrl = new URL(url);
    } catch {
        return res.status(400).send('Invalid URL');
    }

    if (!ALLOWED_PROTOCOLS.includes(parsedUrl.protocol)) {
        return res.status(400).send('Only HTTP and HTTPS protocols are allowed');
    }

    // Disallow circular requests
    const serverUrl = req.protocol + '://' + req.get('host');
    if (url.startsWith(serverUrl)) {
        return res.status(400).send('Circular requests are not allowed');
    }

    // Block requests to private/internal IP addresses (SSRF protection)
    try {
        const hostname = parsedUrl.hostname;
        // Resolve hostname to IP addresses to prevent DNS rebinding
        const { address } = await dns.lookup(hostname);
        if (isPrivateIp(address)) {
            console.warn(`CORS proxy blocked request to private IP: ${hostname} -> ${address}`);
            return res.status(403).send('Requests to private/internal addresses are not allowed');
        }
    } catch (dnsError) {
        console.error('CORS proxy DNS resolution failed:', dnsError);
        return res.status(400).send('Could not resolve hostname');
    }

    try {
        const headers = JSON.parse(JSON.stringify(req.headers));
        const headersToRemove = [
            'x-csrf-token', 'host', 'referer', 'origin', 'cookie',
            'x-forwarded-for', 'x-forwarded-protocol', 'x-forwarded-proto',
            'x-forwarded-host', 'x-real-ip', 'sec-fetch-mode',
            'sec-fetch-site', 'sec-fetch-dest',
        ];

        headersToRemove.forEach(header => delete headers[header]);

        const bodyMethods = ['POST', 'PUT', 'PATCH'];

        const response = await fetch(url, {
            method: req.method,
            headers: headers,
            body: bodyMethods.includes(req.method) ? JSON.stringify(req.body) : undefined,
        });

        // Copy over relevant response params to the proxy response
        await forwardFetchResponse(response, res);
    } catch (error) {
        console.error('Error in CORS proxy middleware:', error);
        if (!res.headersSent) {
            return res.sendStatus(500);
        }
        return res.end();
    }
}
