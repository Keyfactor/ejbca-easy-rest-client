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
package com.keyfactor.ejbca.client.ca.management;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.keyfactor.ejbca.client.LogCapture;
import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;

/**
 * Tests {@link ImportCrlCommand} against a local HTTPS server.
 */
public class ImportCrlCommandUnitTest extends CertificateCommandUnitTestBase {

	private static byte[] crl;

	@BeforeAll
	public static void createCrl() throws Exception {
		final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		final KeyPair keys = generator.generateKeyPair();
		final X509v2CRLBuilder builder = new X509v2CRLBuilder(new X500Name(ISSUER_DN), new Date());
		builder.setNextUpdate(new Date(System.currentTimeMillis() + 24L * 60 * 60 * 1000));
		builder.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.valueOf(7)));
		crl = builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(keys.getPrivate())).getEncoded();
	}

	@BeforeEach
	public void respondWithSuccess() {
		server.respondWith(200, "");
	}

	@Test
	public void derCrlIsUploadedAsMultipartWithPartitionZero() throws Exception {
		assertEquals(CommandResult.SUCCESS, importCrl("--crl", writeCrl()));
		assertEquals("POST", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/ca/" + ENCODED_ISSUER_DN + "/importcrl", server.getLastRawPath());
		assertTrue(server.getLastContentType().startsWith("multipart/form-data; boundary="),
				server.getLastContentType());
		// The partition index is sent even when it is the default, because EJBCA requires it
		assertEquals("0", getTextPart(server.getLastBody(), "crlPartitionIndex"));
		assertTrue(server.getLastBody().contains("name=\"crlFile\"; filename=\"crl.der\""), server.getLastBody());
		assertTrue(containsBytes(server.getLastBodyBytes(), crl), "The DER CRL was not sent unchanged.");
	}

	@Test
	public void pemCrlIsConvertedToDer() throws Exception {
		final String pem = "-----BEGIN X509 CRL-----\n" + Base64.getMimeEncoder().encodeToString(crl)
				+ "\n-----END X509 CRL-----\n";
		assertEquals(CommandResult.SUCCESS, importCrl("--crl", writeFile("ca.pem", pem)));
		assertTrue(containsBytes(server.getLastBodyBytes(), crl), "The PEM CRL was not sent as DER.");
	}

	@Test
	public void partitionIsSent() throws Exception {
		assertEquals(CommandResult.SUCCESS, importCrl("--crl", writeCrl(), "--partition", "2"));
		assertEquals("2", getTextPart(server.getLastBody(), "crlPartitionIndex"));
	}

	@Test
	public void invalidPartitionIsRejectedWithoutARequest() throws Exception {
		final String crlFile = writeCrl();
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, importCrl("--crl", crlFile, "--partition", "-1"));
		assertEquals(CommandResult.CLI_FAILURE, importCrl("--crl", crlFile, "--partition", "one"));
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void fileThatIsNotACrlIsRejectedWithoutARequest() throws Exception {
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, importCrl("--crl", writeFile("not.crl", "not a CRL")));
		assertEquals(CommandResult.CLI_FAILURE, importCrl("--crl", newDirectory().resolve("missing.crl").toString()));
		assertEquals(CommandResult.CLI_FAILURE, importCrl("--crl", writeFile("empty.crl", "")));
		assertEquals(CommandResult.CLI_FAILURE,
				run(new ImportCrlCommand(), "--issuerdn", "", "--crl", writeCrl()));
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void serverErrorGivesFailureWithPartitionHint() throws Exception {
		server.respondWith(500, "{\"error_code\":500,\"error_message\":\"General failure.\"}");
		try (LogCapture log = new LogCapture(ImportCrlCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, importCrl("--crl", writeCrl()));
			assertTrue(log.getOutput().contains("already been imported for another partition"), log.getOutput());
		}
	}

	@Test
	public void rejectedCrlGivesFailure() throws Exception {
		server.respondWith(400,
				"{\"error_code\":400,\"error_message\":\"CRL #7 or higher is already in the database.\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, importCrl("--crl", writeCrl()));
	}

	private static String writeCrl() throws Exception {
		return Files.write(newDirectory().resolve("ca.crl"), crl).toString();
	}

	private static CommandResult importCrl(final String... arguments) {
		final String[] all = new String[arguments.length + 2];
		all[0] = "--issuerdn";
		all[1] = ISSUER_DN;
		System.arraycopy(arguments, 0, all, 2, arguments.length);
		return run(new ImportCrlCommand(), all);
	}

	/** @return the value of a text part in a multipart/form-data body, or null if there is no such part */
	private static String getTextPart(final String body, final String name) {
		final String header = "name=\"" + name + "\"";
		final int headerStart = body.indexOf(header);
		if (headerStart < 0) {
			return null;
		}
		final int valueStart = body.indexOf("\r\n\r\n", headerStart) + 4;
		return body.substring(valueStart, body.indexOf("\r\n", valueStart));
	}

	private static boolean containsBytes(final byte[] haystack, final byte[] needle) {
		// ISO-8859-1 maps every byte to one char, so a byte sequence can be found with String.contains
		return new String(haystack, StandardCharsets.ISO_8859_1)
				.contains(new String(needle, StandardCharsets.ISO_8859_1));
	}
}
