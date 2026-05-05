import { Buffer } from 'node:buffer';
import type dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import type net from 'node:net';
import { URL } from 'node:url';

import { badGatewayStatusCodes, errorCodeToStatusCode } from './statuses';
import type { SocketWithPreviousStats } from './utils/count_target_bytes';
import { countTargetBytes } from './utils/count_target_bytes';
import { getBasicAuthorizationHeader } from './utils/get_basic';
import { validHeadersOnly } from './utils/valid_headers_only';

export interface HandlerOpts {
    upstreamProxyUrlParsed: URL;
    ignoreUpstreamProxyCertificate: boolean;
    localAddress?: string;
    ipFamily?: number;
    dnsLookup?: typeof dns['lookup'];
    httpAgent?: http.Agent;
    httpsAgent?: https.Agent;
    extraConnectHeaders?: Record<string, string>;
}

/**
 * Forwards an HTTP request through a CONNECT tunnel to the upstream proxy.
 * Equivalent to curl --proxytunnel / -p behavior:
 * 1. CONNECT hostname:port to upstream proxy
 * 2. Write the original HTTP request through the tunnel
 * 3. Parse and relay the response back to the client
 */
export const forwardConnect = async (
    request: http.IncomingMessage,
    response: http.ServerResponse,
    handlerOpts: HandlerOpts,
): Promise<void> => new Promise((resolve, reject) => {
    const proxy = handlerOpts.upstreamProxyUrlParsed;

    let targetUrl: URL;
    try {
        targetUrl = new URL(request.url!);
    } catch {
        reject(new Error(`Target "${request.url}" could not be parsed`));
        return;
    }

    const targetHost = targetUrl.hostname;
    const targetPort = targetUrl.port || '80';
    const connectTarget = `${targetHost}:${targetPort}`;

    const connectOptions: Record<string, unknown> = {
        method: 'CONNECT',
        path: connectTarget,
        headers: {
            ...(handlerOpts.extraConnectHeaders || {}),
            host: connectTarget,
        },
        localAddress: handlerOpts.localAddress,
        family: handlerOpts.ipFamily,
        lookup: handlerOpts.dnsLookup,
    };

    if (proxy.username || proxy.password) {
        (connectOptions.headers as Record<string, string>)['proxy-authorization'] = getBasicAuthorizationHeader(proxy);
    }

    const connectClient = proxy.protocol === 'https:'
        ? https.request(proxy.origin, {
            ...connectOptions,
            rejectUnauthorized: !handlerOpts.ignoreUpstreamProxyCertificate,
            agent: handlerOpts.httpsAgent,
        } as https.RequestOptions)
        : http.request(proxy.origin, {
            ...connectOptions,
            agent: handlerOpts.httpAgent,
        } as http.RequestOptions);

    connectClient.once('socket', (targetSocket: SocketWithPreviousStats) => {
        targetSocket.previousBytesRead = targetSocket.bytesRead;
        targetSocket.previousBytesWritten = targetSocket.bytesWritten;
        countTargetBytes(request.socket, targetSocket, (handler) => response.once('close', handler));
    });

    connectClient.on('connect', (connectResponse: http.IncomingMessage, tunnelSocket: net.Socket) => {
        if (connectResponse.statusCode !== 200) {
            tunnelSocket.destroy();

            if (connectResponse.statusCode === 407) {
                reject(new Error('407 Proxy Authentication Required'));
            } else {
                response.statusCode = badGatewayStatusCodes.NON_200;
                response.setHeader('content-type', 'text/plain; charset=utf-8');
                response.end(http.STATUS_CODES[response.statusCode]);
                resolve();
            }
            return;
        }

        // Tunnel established — write the original HTTP request through it
        const path = targetUrl.pathname + targetUrl.search;
        const requestLine = `${request.method} ${path} HTTP/${request.httpVersion}\r\n`;

        const headers = validHeadersOnly(request.rawHeaders);
        let headerString = '';
        for (let i = 0; i < headers.length; i += 2) {
            headerString += `${headers[i]}: ${headers[i + 1]}\r\n`;
        }

        tunnelSocket.write(`${requestLine}${headerString}\r\n`);
        request.pipe(tunnelSocket, { end: false });

        // Parse the HTTP response coming back through the tunnel
        let responseData = Buffer.alloc(0);
        let headersParsed = false;

        tunnelSocket.on('data', (chunk: Buffer) => {
            if (headersParsed) {
                response.write(chunk);
                return;
            }

            responseData = Buffer.concat([responseData, chunk]);
            const headerEndIndex = responseData.indexOf('\r\n\r\n');
            if (headerEndIndex === -1) return;

            headersParsed = true;

            const headerSection = responseData.subarray(0, headerEndIndex).toString();
            const lines = headerSection.split('\r\n');

            // Parse status line
            let statusCode = 200;
            let statusMessage = '';
            const statusMatch = lines[0].match(/^HTTP\/\d+\.\d+\s+(\d+)\s*(.*)/);
            if (statusMatch) {
                statusCode = parseInt(statusMatch[1], 10);
                statusMessage = statusMatch[2];
            }

            // Parse headers
            const responseHeaders: string[] = [];
            for (let i = 1; i < lines.length; i++) {
                const colonIndex = lines[i].indexOf(':');
                if (colonIndex > 0) {
                    responseHeaders.push(lines[i].substring(0, colonIndex), lines[i].substring(colonIndex + 1).trimStart());
                }
            }

            if (statusCode < 100 || statusCode > 999) {
                statusCode = badGatewayStatusCodes.STATUS_CODE_OUT_OF_RANGE;
            }

            response.writeHead(statusCode, statusMessage, responseHeaders);

            const bodyStart = headerEndIndex + 4;
            if (bodyStart < responseData.length) {
                response.write(responseData.subarray(bodyStart));
            }
        });

        tunnelSocket.on('end', () => {
            response.end();
            resolve();
        });

        tunnelSocket.on('error', (error: NodeJS.ErrnoException) => {
            if (response.headersSent) {
                response.end();
                resolve();
                return;
            }
            response.statusCode = errorCodeToStatusCode[error.code!] ?? badGatewayStatusCodes.GENERIC_ERROR;
            response.setHeader('content-type', 'text/plain; charset=utf-8');
            response.end(http.STATUS_CODES[response.statusCode]);
            resolve();
        });

        response.on('close', () => {
            tunnelSocket.destroy();
        });
    });

    connectClient.on('error', (error: NodeJS.ErrnoException) => {
        if (response.headersSent) {
            resolve();
            return;
        }
        response.statusCode = errorCodeToStatusCode[error.code!] ?? badGatewayStatusCodes.GENERIC_ERROR;
        response.setHeader('content-type', 'text/plain; charset=utf-8');
        response.end(http.STATUS_CODES[response.statusCode]);
        resolve();
    });

    connectClient.end();
});
