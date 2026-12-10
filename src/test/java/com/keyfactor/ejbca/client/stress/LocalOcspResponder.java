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

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.Req;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * A local OCSP responder over plain HTTP on 127.0.0.1 for unit tests of <code>ocspstress</code>. It answers every POST
 * with a GOOD status for each requested certificate, echoing the request nonce. The responses are signed by its CA
 * unless it is told to use a responder certificate. It counts requests, connections and how many requests were handled
 * at the same time.
 */
final class LocalOcspResponder implements AutoCloseable {

	private static final String LOOPBACK = "127.0.0.1";

	private final HttpServer server;
	private final ExecutorService executor = Executors.newCachedThreadPool();
	private final KeyPair caKeys;
	private final X500Name caName;
	private final X509Certificate caCertificate;
	private final X509CertificateHolder caCertificateHolder;
	// Who signs the responses, and the certificates included in them; changed between test runs only
	private volatile ContentSigner signer;
	private volatile RespID responderId;
	private volatile X509CertificateHolder[] includedCertificates;
	private volatile String lastRequestSignatureAlgorithm;

	private volatile long responseDelayMillis;
	private volatile String lastCertIdHashAlgorithm;
	private final AtomicInteger requestCount = new AtomicInteger();
	private final AtomicInteger inFlight = new AtomicInteger();
	private final AtomicInteger maxInFlight = new AtomicInteger();
	private final Set<InetSocketAddress> clientAddresses = ConcurrentHashMap.newKeySet();

	LocalOcspResponder() throws Exception {
		final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		caKeys = generator.generateKeyPair();
		caName = new X500Name("CN=Erce Test OCSP CA,O=Example,C=SE");
		caCertificateHolder = newCertificateBuilder(caName, BigInteger.ONE, caName, caKeys.getPublic())
				.build(new JcaContentSignerBuilder("SHA256withECDSA").build(caKeys.getPrivate()));
		caCertificate = new JcaX509CertificateConverter().getCertificate(caCertificateHolder);
		signWithCaKey(false);

		server = HttpServer.create(new InetSocketAddress(LOOPBACK, 0), 0);
		server.createContext("/", this::handle);
		server.setExecutor(executor);
		server.start();
	}

	private static X509v3CertificateBuilder newCertificateBuilder(final X500Name issuer, final BigInteger serialNumber,
			final X500Name subject, final PublicKey publicKey) {
		final long now = System.currentTimeMillis();
		return new JcaX509v3CertificateBuilder(issuer, serialNumber, new Date(now - 60_000L),
				new Date(now + 24L * 60 * 60 * 1000), subject, publicKey);
	}

	/**
	 * Signs the following responses with the CA key.
	 *
	 * @param includeCaCertificate true to include the CA certificate in the responses
	 */
	void signWithCaKey(final boolean includeCaCertificate) throws Exception {
		// The signer is shared by the handler threads, so it is only used under a lock
		signer = new JcaContentSignerBuilder("SHA256withECDSA").build(caKeys.getPrivate());
		responderId = new RespID(caName);
		includedCertificates = includeCaCertificate ? new X509CertificateHolder[] { caCertificateHolder } : null;
	}

	/**
	 * Signs the following responses with a responder key, and includes the responder certificate in them.
	 *
	 * @param issuedByCa false to sign the responder certificate with another key than the CA's, under the CA's name
	 * @param forOcspSigning false to leave out the OCSP signing extended key usage
	 */
	void signWithResponderCertificate(final boolean issuedByCa, final boolean forOcspSigning) throws Exception {
		final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		final KeyPair responderKeys = generator.generateKeyPair();
		final KeyPair issuerKeys = issuedByCa ? caKeys : generator.generateKeyPair();
		final X500Name responderName = new X500Name("CN=Erce Test OCSP Responder,O=Example,C=SE");
		final X509v3CertificateBuilder builder = newCertificateBuilder(caName, BigInteger.TWO, responderName,
				responderKeys.getPublic());
		if (forOcspSigning) {
			builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_OCSPSigning));
		}
		final X509CertificateHolder responderCertificate = builder
				.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKeys.getPrivate()));
		signer = new JcaContentSignerBuilder("SHA256withECDSA").build(responderKeys.getPrivate());
		responderId = new RespID(responderName);
		includedCertificates = new X509CertificateHolder[] { responderCertificate };
	}

	private void handle(final HttpExchange exchange) throws IOException {
		requestCount.incrementAndGet();
		clientAddresses.add(exchange.getRemoteAddress());
		maxInFlight.accumulateAndGet(inFlight.incrementAndGet(), Math::max);
		try {
			final byte[] request;
			try (InputStream in = exchange.getRequestBody()) {
				request = in.readAllBytes();
			}
			final long delay = responseDelayMillis;
			if (delay > 0) {
				Thread.sleep(delay);
			}
			final byte[] response = respond(new OCSPReq(request));
			exchange.getResponseHeaders().set("Content-Type", "application/ocsp-response");
			exchange.sendResponseHeaders(200, response.length);
			try (OutputStream out = exchange.getResponseBody()) {
				out.write(response);
			}
		} catch (Exception e) {
			exchange.sendResponseHeaders(500, -1);
			exchange.close();
		} finally {
			inFlight.decrementAndGet();
		}
	}

	private byte[] respond(final OCSPReq request) throws Exception {
		lastRequestSignatureAlgorithm = request.isSigned() ? request.getSignatureAlgOID().getId() : null;
		final BasicOCSPRespBuilder builder = new BasicOCSPRespBuilder(responderId);
		for (Req single : request.getRequestList()) {
			lastCertIdHashAlgorithm = single.getCertID().getHashAlgOID().getId();
			builder.addResponse(single.getCertID(), CertificateStatus.GOOD);
		}
		final Extension nonce = request.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
		if (nonce != null) {
			builder.setResponseExtensions(new Extensions(nonce));
		}
		final ContentSigner currentSigner = signer;
		final BasicOCSPResp basic;
		synchronized (currentSigner) {
			basic = builder.build(currentSigner, includedCertificates, new Date());
		}
		return new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basic).getEncoded();
	}

	/** @return the value for <code>--ocspurl</code> */
	String getUrl() {
		return "http://" + LOOPBACK + ":" + server.getAddress().getPort() + "/ejbca/publicweb/status/ocsp";
	}

	/** @return the CA certificate, which signs the responses or the responder certificate */
	X509Certificate getCaCertificate() {
		return caCertificate;
	}

	/** Delays every following response, to keep requests in flight at the same time. */
	void setResponseDelay(final long millis) {
		responseDelayMillis = millis;
	}

	/** Forgets the requests, connections and highest number of requests in flight counted so far. */
	void resetStatistics() {
		requestCount.set(0);
		clientAddresses.clear();
		maxInFlight.set(0);
	}

	/** @return the OID of the signature algorithm of the last request, or null if it was not signed */
	String getLastRequestSignatureAlgorithm() {
		return lastRequestSignatureAlgorithm;
	}

	/** @return the OID of the hash algorithm in the CertID of the last request */
	String getLastCertIdHashAlgorithm() {
		return lastCertIdHashAlgorithm;
	}

	int getRequestCount() {
		return requestCount.get();
	}

	/** @return how many client connections (distinct client addresses and ports) sent requests */
	int getConnectionCount() {
		return clientAddresses.size();
	}

	/** @return how many requests were handled at the same time, at most */
	int getMaxConcurrentRequests() {
		return maxInFlight.get();
	}

	@Override
	public void close() {
		server.stop(0);
		executor.shutdownNow();
	}
}
