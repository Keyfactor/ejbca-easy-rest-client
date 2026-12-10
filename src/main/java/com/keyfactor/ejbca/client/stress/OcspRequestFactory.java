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
import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;

import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.OCSPException;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPReqBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/**
 * Builds the encoded OCSP requests of an <code>ocspstress</code> run. What is the same for every request, such as the
 * hashes of the CA name and key and the signer's certificate chain, is computed once here, so that a worker only adds
 * the serial number, the nonce and the signature.
 */
final class OcspRequestFactory {

	private final CertificateID template;
	private final int nonceLength;
	private final PrivateKey signingKey;
	private final String signatureAlgorithm;
	private final X500Name requestorName;
	private final X509CertificateHolder[] signerChain;

	/**
	 * @param caCertificate the CA that issued the certificates whose status is requested
	 * @param certIdHash the hash algorithm for the CertID
	 * @param nonceLength the nonce length in bytes, or 0 for no nonce
	 * @param signingKey the key that signs the requests, or null for unsigned requests
	 * @param signingCertChain the certificate chain of the signing key, or null for unsigned requests
	 * @param signatureAlgorithm the signature algorithm, or null for unsigned requests
	 */
	OcspRequestFactory(final X509CertificateHolder caCertificate, final AlgorithmIdentifier certIdHash,
			final int nonceLength, final PrivateKey signingKey, final X509Certificate[] signingCertChain,
			final String signatureAlgorithm)
			throws OperatorCreationException, OCSPException, CertificateEncodingException, IOException {
		// The serial number is replaced in each request; the hashes of the CA name and key are kept
		this.template = new CertificateID(new JcaDigestCalculatorProviderBuilder()
				.setProvider(BouncyCastleProvider.PROVIDER_NAME).build().get(certIdHash), caCertificate, BigInteger.ONE);
		this.nonceLength = Math.max(0, nonceLength);
		this.signingKey = signingKey;
		this.signatureAlgorithm = signatureAlgorithm;
		if (signingKey != null) {
			signerChain = new X509CertificateHolder[signingCertChain.length];
			for (int i = 0; i < signingCertChain.length; i++) {
				signerChain[i] = new X509CertificateHolder(signingCertChain[i].getEncoded());
			}
			requestorName = signerChain[0].getSubject();
		} else {
			signerChain = null;
			requestorName = null;
		}
	}

	/** @return true if the request for a serial number is the same every time: it has no nonce and no signature */
	boolean isFixed() {
		return nonceLength == 0 && signingKey == null;
	}

	/** @return a builder for one worker thread */
	Builder newBuilder() throws OperatorCreationException {
		return new Builder();
	}

	/** An encoded request, and its nonce or null. */
	record Request(byte[] encoded, byte[] nonce) {
	}

	/** Builds requests for one worker thread. It keeps a random source and a signer, so it is not thread-safe. */
	final class Builder {

		private final SecureRandom random;
		private final ContentSigner signer;

		private Builder() throws OperatorCreationException {
			random = nonceLength > 0 ? new SecureRandom() : null;
			signer = signingKey == null ? null
					: new JcaContentSignerBuilder(signatureAlgorithm).setProvider(BouncyCastleProvider.PROVIDER_NAME)
							.build(signingKey);
		}

		/** @return the request for the status of the certificate with this serial number */
		Request build(final BigInteger serialNumber) throws OCSPException, IOException {
			final OCSPReqBuilder builder = new OCSPReqBuilder();
			builder.addRequest(CertificateID.deriveCertificateID(template, serialNumber));
			byte[] nonce = null;
			if (random != null) {
				nonce = new byte[nonceLength];
				random.nextBytes(nonce);
				builder.setRequestExtensions(new Extensions(new Extension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce,
						false, new DEROctetString(nonce).getEncoded())));
			}
			final OCSPReq request;
			if (signer != null) {
				builder.setRequestorName(requestorName);
				request = builder.build(signer, signerChain);
			} else {
				request = builder.build();
			}
			return new Request(request.getEncoded(), nonce);
		}
	}
}
