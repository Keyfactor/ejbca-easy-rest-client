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
package com.keyfactor.ejbca.client;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

/**
 * A local HTTPS server on 127.0.0.1 that stands in for EJBCA in unit tests. It answers every request with the status
 * and body set by {@link #respondWith(int, String)} and records the last request, so a test can check what a command
 * sent. Its TLS certificate is issued by a CA that is also in the chain of {@link #getClientKeystore()}, so commands
 * connect with <code>--trust-authkeystore-chain</code>. Requests are handled in parallel, and the server counts how
 * many were handled at the same time and over how many connections, for the stress test commands.
 */
public final class LocalRestServer implements AutoCloseable {

	public static final String PASSWORD = "foo123";
	private static final String LOOPBACK = "127.0.0.1";

	private final HttpsServer server;
	private final String clientKeystore;

	private volatile int responseStatus = 200;
	private volatile byte[] responseBody = new byte[0];

	private volatile String lastMethod;
	private volatile String lastRawPath;
	private volatile String lastRawQuery;
	private volatile String lastContentType;
	private volatile String lastAccept;
	private volatile byte[] lastBodyBytes = new byte[0];
	private final AtomicInteger requestCount = new AtomicInteger();
	private final ExecutorService executor = Executors.newCachedThreadPool();
	private volatile long responseDelayMillis;
	private final AtomicInteger inFlight = new AtomicInteger();
	private final AtomicInteger maxInFlight = new AtomicInteger();
	private final Set<InetSocketAddress> clientAddresses = ConcurrentHashMap.newKeySet();

	/**
	 * Starts the server.
	 *
	 * @param directory where the client keystore is written
	 */
	public LocalRestServer(final Path directory) throws Exception {
		final KeyPair caKeys = generateKeyPair();
		final X509Certificate caCertificate = createCertificate("CN=Erce Test CA,O=Example,C=SE", caKeys.getPublic(),
				null, caKeys, true, null);
		final KeyPair serverKeys = generateKeyPair();
		final X509Certificate serverCertificate = createCertificate("CN=" + LOOPBACK, serverKeys.getPublic(),
				caCertificate, caKeys, false, new GeneralName(GeneralName.iPAddress, LOOPBACK));
		final KeyPair clientKeys = generateKeyPair();
		final X509Certificate clientCertificate = createCertificate("CN=Erce Test Admin,O=Example,C=SE",
				clientKeys.getPublic(), caCertificate, caKeys, false, null);

		final KeyStore clientKeyStore = KeyStore.getInstance("PKCS12");
		clientKeyStore.load(null, null);
		clientKeyStore.setKeyEntry("client", clientKeys.getPrivate(), PASSWORD.toCharArray(),
				new Certificate[] { clientCertificate, caCertificate });
		final File clientKeystoreFile = directory.resolve("local-rest-server-client.p12").toFile();
		try (OutputStream out = new FileOutputStream(clientKeystoreFile)) {
			clientKeyStore.store(out, PASSWORD.toCharArray());
		}
		clientKeystore = clientKeystoreFile.getAbsolutePath();

		final KeyStore serverKeyStore = KeyStore.getInstance("PKCS12");
		serverKeyStore.load(null, null);
		serverKeyStore.setKeyEntry("server", serverKeys.getPrivate(), PASSWORD.toCharArray(),
				new Certificate[] { serverCertificate, caCertificate });
		final KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
		keyManagerFactory.init(serverKeyStore, PASSWORD.toCharArray());
		final SSLContext sslContext = SSLContext.getInstance("TLS");
		sslContext.init(keyManagerFactory.getKeyManagers(), null, null);

		server = HttpsServer.create(new InetSocketAddress(LOOPBACK, 0), 0);
		server.setHttpsConfigurator(new HttpsConfigurator(sslContext));
		server.createContext("/", this::handle);
		server.setExecutor(executor);
		server.start();
	}

	private void handle(final HttpExchange exchange) throws IOException {
		requestCount.incrementAndGet();
		clientAddresses.add(exchange.getRemoteAddress());
		maxInFlight.accumulateAndGet(inFlight.incrementAndGet(), Math::max);
		try {
			respond(exchange);
		} finally {
			inFlight.decrementAndGet();
		}
	}

	private void respond(final HttpExchange exchange) throws IOException {
		lastMethod = exchange.getRequestMethod();
		lastRawPath = exchange.getRequestURI().getRawPath();
		lastRawQuery = exchange.getRequestURI().getRawQuery();
		lastContentType = exchange.getRequestHeaders().getFirst("Content-Type");
		lastAccept = exchange.getRequestHeaders().getFirst("Accept");
		try (InputStream in = exchange.getRequestBody()) {
			lastBodyBytes = in.readAllBytes();
		}
		final long delay = responseDelayMillis;
		if (delay > 0) {
			try {
				Thread.sleep(delay);
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
			}
		}
		final byte[] body = responseBody;
		// A length of -1 sends no body, which a 204 requires
		exchange.sendResponseHeaders(responseStatus, body.length == 0 ? -1 : body.length);
		try (OutputStream out = exchange.getResponseBody()) {
			out.write(body);
		}
	}

	/** Sets the status and body of every following response. */
	public void respondWith(final int status, final String body) {
		respondWith(status, body.getBytes(StandardCharsets.UTF_8));
	}

	/** Sets the status and binary body of every following response. */
	public void respondWith(final int status, final byte[] body) {
		responseStatus = status;
		responseBody = body.clone();
	}

	/** Delays every following response, to keep requests in flight at the same time. */
	public void setResponseDelay(final long millis) {
		responseDelayMillis = millis;
	}

	/** Forgets the connections and the highest number of requests in flight counted so far. */
	public void resetConnectionStatistics() {
		clientAddresses.clear();
		maxInFlight.set(0);
	}

	/** @return how many requests were handled at the same time, at most, since the last reset */
	public int getMaxConcurrentRequests() {
		return maxInFlight.get();
	}

	/** @return how many client connections (distinct client addresses and ports) sent requests since the last reset */
	public int getConnectionCount() {
		return clientAddresses.size();
	}

	/** @return the value for <code>--hostname</code> */
	public String getHostname() {
		return LOOPBACK + ":" + server.getAddress().getPort();
	}

	/** @return the path of a PKCS#12 client keystore with password {@value #PASSWORD} */
	public String getClientKeystore() {
		return clientKeystore;
	}

	/** @return how many requests the server has received */
	public int getRequestCount() {
		return requestCount.get();
	}

	public String getLastMethod() {
		return lastMethod;
	}

	/** @return the request path as sent, before percent-decoding */
	public String getLastRawPath() {
		return lastRawPath;
	}

	public String getLastRawQuery() {
		return lastRawQuery;
	}

	public String getLastContentType() {
		return lastContentType;
	}

	/** @return the Accept header of the last request, or null if it had none */
	public String getLastAccept() {
		return lastAccept;
	}

	/** @return the body of the last request, decoded as UTF-8 */
	public String getLastBody() {
		return new String(lastBodyBytes, StandardCharsets.UTF_8);
	}

	/** @return the raw body of the last request, for binary content such as a multipart upload */
	public byte[] getLastBodyBytes() {
		return lastBodyBytes.clone();
	}

	@Override
	public void close() {
		server.stop(0);
		executor.shutdownNow();
	}

	private static KeyPair generateKeyPair() throws Exception {
		final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		return generator.generateKeyPair();
	}

	/** Creates a certificate. If issuer is null, the certificate is self-signed with issuerKeys. */
	private static X509Certificate createCertificate(final String subjectDn, final PublicKey publicKey,
			final X509Certificate issuer, final KeyPair issuerKeys, final boolean isCa, final GeneralName subjectAltName)
			throws Exception {
		final X500Name subject = new X500Name(subjectDn);
		final X500Name issuerName = issuer == null ? subject
				: X500Name.getInstance(issuer.getSubjectX500Principal().getEncoded());
		final long now = System.currentTimeMillis();
		final X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuerName,
				BigInteger.valueOf(now).add(BigInteger.valueOf(System.nanoTime())), new Date(now - 60_000L),
				new Date(now + 24L * 60 * 60 * 1000), subject, publicKey);
		builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
		if (subjectAltName != null) {
			builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(subjectAltName));
		}
		return new JcaX509CertificateConverter().getCertificate(
				builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKeys.getPrivate())));
	}
}
