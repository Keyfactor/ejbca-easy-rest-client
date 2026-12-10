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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Date;

import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Tests that the requests built from precomputed parts are the requests that would be built from scratch.
 */
public class OcspRequestFactoryUnitTest {

	private static final AlgorithmIdentifier SHA256 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256,
			DERNull.INSTANCE);

	private static KeyPair caKeys;
	private static X509Certificate caCertificate;
	private static X509CertificateHolder caHolder;

	@BeforeAll
	public static void createCa() throws Exception {
		if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
			Security.addProvider(new BouncyCastleProvider());
		}
		caKeys = newEcKeyPair();
		caCertificate = selfSigned("CN=Erce Test Factory CA,O=Example,C=SE", caKeys);
		caHolder = new X509CertificateHolder(caCertificate.getEncoded());
	}

	private static KeyPair newEcKeyPair() throws Exception {
		final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		return generator.generateKeyPair();
	}

	private static X509Certificate selfSigned(final String dn, final KeyPair keys) throws Exception {
		final X500Name name = new X500Name(dn);
		final long now = System.currentTimeMillis();
		return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(name, BigInteger.ONE,
				new Date(now - 60_000L), new Date(now + 24L * 60 * 60 * 1000), name, keys.getPublic())
				.build(new JcaContentSignerBuilder("SHA256withECDSA").build(keys.getPrivate())));
	}

	@Test
	public void certIdIsTheOneBuiltFromScratch() throws Exception {
		final BigInteger serial = new BigInteger("1A2B3C4D", 16);
		final OcspRequestFactory factory = new OcspRequestFactory(caHolder, SHA256, 0, null, null, null);
		final OCSPReq request = new OCSPReq(factory.newBuilder().build(serial).encoded());
		final CertificateID expected = new CertificateID(new JcaDigestCalculatorProviderBuilder().build().get(SHA256),
				caHolder, serial);
		assertEquals(1, request.getRequestList().length);
		assertEquals(expected, request.getRequestList()[0].getCertID());
	}

	@Test
	public void requestWithoutNonceOrSignatureIsFixed() throws Exception {
		final OcspRequestFactory factory = new OcspRequestFactory(caHolder, SHA256, 0, null, null, null);
		assertTrue(factory.isFixed());
		final OcspRequestFactory.Request first = factory.newBuilder().build(BigInteger.TEN);
		final OcspRequestFactory.Request second = factory.newBuilder().build(BigInteger.TEN);
		assertArrayEquals(first.encoded(), second.encoded());
		assertNull(first.nonce());
		assertNull(new OCSPReq(first.encoded()).getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce));
	}

	@Test
	public void everyRequestGetsItsOwnNonce() throws Exception {
		final OcspRequestFactory factory = new OcspRequestFactory(caHolder, SHA256, 16, null, null, null);
		assertFalse(factory.isFixed());
		final OcspRequestFactory.Builder builder = factory.newBuilder();
		final OcspRequestFactory.Request first = builder.build(BigInteger.TEN);
		final OcspRequestFactory.Request second = builder.build(BigInteger.TEN);
		assertEquals(16, first.nonce().length);
		assertFalse(Arrays.equals(first.nonce(), second.nonce()));
		final byte[] extensionValue = new OCSPReq(first.encoded())
				.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce).getExtnValue().getOctets();
		assertArrayEquals(first.nonce(), DEROctetString.getInstance(extensionValue).getOctets());
	}

	@Test
	public void signedRequestsCarryTheRequestorAndChainAndVerify() throws Exception {
		final KeyPair signerKeys = newEcKeyPair();
		final X509Certificate signerCertificate = selfSigned("CN=Erce Test Requestor,O=Example,C=SE", signerKeys);
		final OcspRequestFactory factory = new OcspRequestFactory(caHolder, SHA256, 0, signerKeys.getPrivate(),
				new X509Certificate[] { signerCertificate, caCertificate }, "SHA256withECDSA");
		assertFalse(factory.isFixed());
		final OcspRequestFactory.Builder builder = factory.newBuilder();
		// The signer of a builder is used for one request after the other
		for (int i = 0; i < 3; i++) {
			final OCSPReq request = new OCSPReq(builder.build(BigInteger.valueOf(i + 1)).encoded());
			assertTrue(request.isSigned());
			assertNotNull(request.getRequestorName());
			assertEquals(new X500Name("CN=Erce Test Requestor,O=Example,C=SE"),
					X500Name.getInstance(request.getRequestorName().getName()));
			assertEquals(2, request.getCerts().length);
			assertTrue(request.isSignatureValid(new JcaContentVerifierProviderBuilder()
					.setProvider(BouncyCastleProvider.PROVIDER_NAME).build(signerCertificate.getPublicKey())));
		}
	}
}
