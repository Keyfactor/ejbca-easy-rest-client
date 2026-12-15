/*************************************************************************
 *                                                                       *
 *  Keyfactor Community                                                  *
 *                                                                       *
 *  This software is free software; you can redistribute it and/or       *
 *  modify it under the terms of the GNU Lesser General Public           *
 *  License as published by the Free Software Foundation; either         *
 *  version 2.1 of the License, or any later version.                    *
 *                                                                       *
 *  See terms of license at gnu.org.                                     *
 *                                                                       *
 *************************************************************************/
package com.keyfactor.ejbca.client.stress;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLContext;

import org.apache.http.client.config.RequestConfig;
import org.apache.http.impl.NoConnectionReuseStrategy;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClientBuilder;

/**
 * What the stress test commands share: the worker threads and the HTTP client, set up so that the load generator
 * costs as little as possible per request.
 */
final class StressSupport {

	static final String NEW_CONNECTION_ARG = "--newconnection";
	static final String NEW_CONNECTION_HELP = "Open a new connection, with a new TLS handshake for HTTPS, for every "
			+ "request, instead of reusing connections. Use this to load test connection setup and TLS client "
			+ "authentication.";
	static final String TIMEOUT_ARG = "--timeout";
	static final String TIMEOUT_HELP = "Seconds to wait for a connection or for response data before a request "
			+ "counts as failed. Default: 60.";
	static final int DEFAULT_TIMEOUT_SECONDS = 60;
	static final String WARMUP_ARG = "--warmup";
	static final String WARMUP_HELP = "Seconds at the start of the test whose requests are sent but not counted, so that "
			+ "JIT compilation, connection setup and caches warming up on both sides don't affect the results. Default: 0.";

	private StressSupport() {
	}

	/**
	 * Returns a pool with exactly one thread per worker. The common fork-join pool, which CompletableFuture uses by
	 * default, runs at most one fewer task than there are processors, and gives blocking HTTP calls no extra threads.
	 * The threads are daemon threads, so that a worker stuck in a request cannot keep the JVM running.
	 */
	static ExecutorService newWorkerPool(final int threads, final String name) {
		final AtomicInteger number = new AtomicInteger();
		return Executors.newFixedThreadPool(threads, runnable -> {
			final Thread thread = new Thread(runnable, name + "-" + number.getAndIncrement());
			thread.setDaemon(true);
			return thread;
		});
	}

	/**
	 * Returns an HTTP client for all workers of a run, with one pooled connection per worker.
	 *
	 * @param sslContext the TLS context, or null for the JVM's default
	 * @param hostnameVerifier the TLS hostname verifier, or null for HttpClient's default
	 * @param connections the number of workers
	 * @param newConnection true to open a new connection for every request
	 * @param timeoutSeconds the connect and socket timeout
	 */
	static CloseableHttpClient newHttpClient(final SSLContext sslContext, final HostnameVerifier hostnameVerifier,
			final int connections, final boolean newConnection, final int timeoutSeconds) {
		final int timeoutMillis = timeoutSeconds * 1000;
		final HttpClientBuilder builder = HttpClientBuilder.create()
				.setMaxConnTotal(connections)
				.setMaxConnPerRoute(connections)
				// With TLS client authentication, a connection is otherwise tied to the client's principal and only
				// reused by requests that carry it as user token. All workers use the same client certificate.
				.disableConnectionState()
				.setDefaultRequestConfig(RequestConfig.custom()
						.setConnectTimeout(timeoutMillis)
						.setSocketTimeout(timeoutMillis)
						.setConnectionRequestTimeout(timeoutMillis)
						.build());
		if (sslContext != null) {
			builder.setSSLContext(sslContext);
		}
		if (hostnameVerifier != null) {
			builder.setSSLHostnameVerifier(hostnameVerifier);
		}
		if (newConnection) {
			builder.setConnectionReuseStrategy(NoConnectionReuseStrategy.INSTANCE);
		}
		return builder.build();
	}

	/**
	 * Parses the {@value #WARMUP_ARG} value.
	 *
	 * @return the warm-up in seconds, 0 if none was given, or -1 if the value is not a number of 0 or more
	 */
	static int parseWarmup(final String value) {
		if (value == null) {
			return 0;
		}
		try {
			final int warmup = Integer.parseInt(value);
			return warmup >= 0 ? warmup : -1;
		} catch (NumberFormatException e) {
			return -1;
		}
	}

	/**
	 * Parses the {@value #TIMEOUT_ARG} value.
	 *
	 * @return the timeout in seconds, or -1 if the value is not a positive number
	 */
	static int parseTimeout(final String value) {
		if (value == null) {
			return DEFAULT_TIMEOUT_SECONDS;
		}
		try {
			final int timeout = Integer.parseInt(value);
			return timeout > 0 && timeout <= Integer.MAX_VALUE / 1000 ? timeout : -1;
		} catch (NumberFormatException e) {
			return -1;
		}
	}
}
