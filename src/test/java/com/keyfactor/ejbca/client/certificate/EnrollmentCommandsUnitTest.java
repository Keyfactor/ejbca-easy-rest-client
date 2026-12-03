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
package com.keyfactor.ejbca.client.certificate;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.cert.X509Certificate;
import java.util.Base64;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.LogCapture;

/**
 * Tests the commands that enroll for certificates or keystores against a local HTTPS server: the request they send,
 * and the files they write for each response format.
 */
public class EnrollmentCommandsUnitTest extends CertificateCommandUnitTestBase {

	private static final String USERNAME = "testuser";
	private static final String CSR = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBexample\n-----END CERTIFICATE REQUEST-----\n";

	private static X509Certificate certificate;
	private static X509Certificate caCertificate;
	private static String csrFile;

	@BeforeAll
	public static void createTestData() throws Exception {
		certificate = createCertificate("CN=Test User,O=Example,C=SE", BigInteger.valueOf(0x1A2B3C));
		caCertificate = createCertificate(ISSUER_DN, BigInteger.ONE);
		csrFile = writeFile("request.csr", CSR);
	}

	@Test
	public void enrollSendsEndEntityWithUserGeneratedToken() throws Exception {
		server.respondWith(201, derResponse(false));
		assertEquals(CommandResult.SUCCESS, run(new EnrollCertificateCommand(), "--requestfile", csrFile, "--username",
				USERNAME, "--password", "foo123", "--subjectdn", "CN=Test User,O=Example,C=SE", "--ca", "ExampleCA",
				"--certificateprofile", "ENDUSER", "--endentityprofile", "EMPTY", "--destination",
				newDirectory().toString()));
		assertEquals("POST", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/enroll", server.getLastRawPath());
		final JsonObject request = lastRequest();
		assertEquals(CSR, request.get("certificate_request").getAsString());
		assertEquals("PKCS10", request.get("certificate_request_type").getAsString());
		assertEquals("DER", request.get("response_format").getAsString());
		assertFalse(request.get("include_chain").getAsBoolean());
		final JsonObject endEntity = request.getAsJsonObject("end_entity");
		assertEquals(USERNAME, endEntity.get("username").getAsString());
		assertEquals("foo123", endEntity.get("password").getAsString());
		assertEquals("CN=Test User,O=Example,C=SE", endEntity.get("subject_dn").getAsString());
		assertEquals("ExampleCA", endEntity.get("ca_name").getAsString());
		assertEquals("ENDUSER", endEntity.get("certificate_profile_name").getAsString());
		assertEquals("EMPTY", endEntity.get("end_entity_profile_name").getAsString());
		assertEquals("USERGENERATED", endEntity.get("token").getAsString());
		assertFalse(endEntity.has("subject_alt_name"), "Options that were left out must not be sent");
		assertFalse(endEntity.has("email"));
	}

	@Test
	public void derResponseIsWrittenAsPemWithChain() throws Exception {
		server.respondWith(201, derResponse(true));
		final Path destination = newDirectory();
		assertEquals(CommandResult.SUCCESS, run(new CertificateRequestCommand(), "--requestfile", csrFile, "--username",
				USERNAME, "--password", "foo123", "--ca", "ExampleCA", "--includechain", "--destination",
				destination.toString()));
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/certificaterequest", server.getLastRawPath());
		final JsonObject request = lastRequest();
		assertEquals(USERNAME, request.get("username").getAsString());
		assertEquals("ExampleCA", request.get("certificate_authority_name").getAsString());
		assertTrue(request.get("include_chain").getAsBoolean());
		assertEquals(toPem(certificate), Files.readString(destination.resolve(USERNAME + ".pem")));
		assertEquals(toPem(caCertificate), Files.readString(destination.resolve(USERNAME + "-chain.pem")));
	}

	@Test
	public void pkcs7ResponseIsWrittenAsP7b() throws Exception {
		final byte[] pkcs7 = "-----BEGIN PKCS7-----\nMIIexample\n-----END PKCS7-----\n".getBytes(StandardCharsets.US_ASCII);
		server.respondWith(201, "{\"certificate\":\"" + Base64.getEncoder().encodeToString(pkcs7)
				+ "\",\"serial_number\":\"1A2B3C\",\"response_format\":\"PKCS7\"}");
		final Path destination = newDirectory();
		assertEquals(CommandResult.SUCCESS, run(new EnrollCertificateCommand(), "--requestfile", csrFile, "--username",
				USERNAME, "--password", "foo123", "--subjectdn", "CN=Test User", "--ca", "ExampleCA",
				"--certificateprofile", "ENDUSER", "--endentityprofile", "EMPTY", "--responseformat", "PKCS7",
				"--destination", destination.toString()));
		assertEquals("PKCS7", lastRequest().get("response_format").getAsString());
		assertArrayEquals(pkcs7, Files.readAllBytes(destination.resolve(USERNAME + ".p7b")));
	}

	@Test
	public void keystoreIsWrittenReadableOnlyByOwner() throws Exception {
		final byte[] keystore = "not a real keystore".getBytes(StandardCharsets.US_ASCII);
		server.respondWith(201, "{\"certificate\":\"" + Base64.getEncoder().encodeToString(keystore)
				+ "\",\"serial_number\":\"1A2B3C\",\"response_format\":\"PKCS12\",\"certificate_chain\":[\""
				+ toBase64(caCertificate) + "\"]}");
		final Path destination = newDirectory();
		assertEquals(CommandResult.SUCCESS, run(new EnrollKeystoreCommand(), "--username", USERNAME, "--password",
				"foo123", "--keyalg", "RSA", "--keyspec", "3072", "--destination", destination.toString()));
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/enrollkeystore", server.getLastRawPath());
		final JsonObject request = lastRequest();
		assertEquals("RSA", request.get("key_alg").getAsString());
		assertEquals("3072", request.get("key_spec").getAsString());
		final Path keystoreFile = destination.resolve(USERNAME + ".p12");
		assertArrayEquals(keystore, Files.readAllBytes(keystoreFile));
		assertEquals(toPem(caCertificate), Files.readString(destination.resolve(USERNAME + "-chain.pem")));
		Assumptions.assumeTrue(keystoreFile.getFileSystem().supportedFileAttributeViews().contains("posix"));
		assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(keystoreFile)));
	}

	@Test
	public void keystoreWithoutSerialNumberIsReportedWithoutOne() throws Exception {
		// EJBCA leaves out serial_number when finalize returns a keystore
		final byte[] keystore = "not a real keystore".getBytes(StandardCharsets.US_ASCII);
		server.respondWith(201, "{\"certificate\":\"" + Base64.getEncoder().encodeToString(keystore)
				+ "\",\"response_format\":\"PKCS12\"}");
		final Path destination = newDirectory();
		try (LogCapture log = new LogCapture(FinalizeEnrollmentCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new FinalizeEnrollmentCommand(), "--requestid", "1234",
					"--responseformat", "P12", "--password", "foo123", "--destination", destination.toString()));
			assertTrue(log.getOutput().startsWith("Certificate was issued. PKCS12 keystore written to file"),
					log.getOutput());
			assertFalse(log.getOutput().contains("null"), log.getOutput());
		}
		assertArrayEquals(keystore, Files.readAllBytes(destination.resolve("request-1234.p12")));
	}

	@Test
	public void existingKeystoreIsReplacedAndLeftNoTemporaryFile() throws Exception {
		final byte[] keystore = "the new keystore".getBytes(StandardCharsets.US_ASCII);
		server.respondWith(201, "{\"certificate\":\"" + Base64.getEncoder().encodeToString(keystore)
				+ "\",\"serial_number\":\"1A2B3C\",\"response_format\":\"JKS\"}");
		final Path destination = newDirectory();
		final Path keystoreFile = Files.writeString(destination.resolve(USERNAME + ".jks"), "the old keystore");
		assertEquals(CommandResult.SUCCESS, run(new EnrollKeystoreCommand(), "--username", USERNAME, "--password",
				"foo123", "--keyalg", "RSA", "--keyspec", "3072", "--destination", destination.toString()));
		assertArrayEquals(keystore, Files.readAllBytes(keystoreFile));
		try (var files = Files.list(destination)) {
			assertEquals(1, files.count(), "Only the keystore must be left in the destination");
		}
		Assumptions.assumeTrue(keystoreFile.getFileSystem().supportedFileAttributeViews().contains("posix"));
		assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(keystoreFile)));
	}

	@Test
	public void pemKeystoreIsSecretAndPemCertificateIsWritten() throws Exception {
		final byte[] pemKeystore = (toPem(certificate) + "-----BEGIN PRIVATE KEY-----\nMIIexample\n-----END PRIVATE KEY-----\n")
				.getBytes(StandardCharsets.US_ASCII);
		server.respondWith(201, "{\"certificate\":\"" + Base64.getEncoder().encodeToString(pemKeystore)
				+ "\",\"serial_number\":\"1A2B3C\",\"response_format\":\"PEM\"}");
		final Path destination = newDirectory();
		assertEquals(CommandResult.SUCCESS, run(new FinalizeEnrollmentCommand(), "--requestid", "1", "--responseformat",
				"pem", "--password", "foo123", "--destination", destination.toString()));
		assertEquals("PEM", lastRequest().get("response_format").getAsString(), "The format must be sent in uppercase");
		final Path keystoreFile = destination.resolve("request-1.pem");
		assertArrayEquals(pemKeystore, Files.readAllBytes(keystoreFile));

		final byte[] pemCertificate = toPem(certificate).getBytes(StandardCharsets.US_ASCII);
		server.respondWith(201, "{\"certificate\":\"" + Base64.getEncoder().encodeToString(pemCertificate)
				+ "\",\"serial_number\":\"1A2B3C\",\"response_format\":\"PEM\"}");
		assertEquals(CommandResult.SUCCESS, run(new FinalizeEnrollmentCommand(), "--requestid", "2", "--responseformat",
				"PEM", "--password", "foo123", "--destination", destination.toString()));
		final Path certificateFile = destination.resolve("request-2.pem");
		assertArrayEquals(pemCertificate, Files.readAllBytes(certificateFile));

		Assumptions.assumeTrue(keystoreFile.getFileSystem().supportedFileAttributeViews().contains("posix"));
		assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(keystoreFile)));
	}

	@Test
	public void finalizeUsesRequestIdInPathAndFileName() throws Exception {
		server.respondWith(201, derResponse(false));
		final Path destination = newDirectory();
		assertEquals(CommandResult.SUCCESS, run(new FinalizeEnrollmentCommand(), "--requestid", "1234",
				"--responseformat", "DER", "--password", "foo123", "--destination", destination.toString()));
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/1234/finalize", server.getLastRawPath());
		final JsonObject request = lastRequest();
		assertEquals("DER", request.get("response_format").getAsString());
		assertFalse(request.has("key_alg"), "Options that were left out must not be sent");
		assertTrue(Files.exists(destination.resolve("request-1234.pem")));
	}

	@Test
	public void finalizeRejectsRequestIdThatIsNotANumber() {
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, run(new FinalizeEnrollmentCommand(), "--requestid", "abc",
				"--responseformat", "DER", "--password", "foo123"));
		assertEquals(requests, server.getRequestCount(), "Nothing must be sent");
	}

	@Test
	public void compositeKemSendsBothPublicKeys() throws Exception {
		server.respondWith(201, derResponse(false));
		final String mlkemKey = writeFile("mlkem.pem", "-----BEGIN PUBLIC KEY-----\nMLKEM\n-----END PUBLIC KEY-----\n");
		final String traditionalKey = writeFile("ec.pem", "-----BEGIN PUBLIC KEY-----\nEC\n-----END PUBLIC KEY-----\n");
		assertEquals(CommandResult.SUCCESS, run(new EnrollCompositeKemCommand(), "--keyalg",
				"MLKEM768-ECDH-P256-SHA3-256", "--mlkempublickey", mlkemKey, "--traditionalpublickey", traditionalKey,
				"--username", USERNAME, "--password", "foo123", "--ca", "ExampleCA", "--destination",
				newDirectory().toString()));
		assertEquals("/ejbca/ejbca-rest-api/v2/certificate/enrollcompositekem", server.getLastRawPath());
		final JsonObject request = lastRequest();
		assertEquals("MLKEM768-ECDH-P256-SHA3-256", request.get("key_algorithm").getAsString());
		assertEquals(Files.readString(Path.of(mlkemKey)), request.get("mlkem_public_key").getAsString());
		assertEquals(Files.readString(Path.of(traditionalKey)), request.get("traditional_public_key").getAsString());
		assertEquals("ExampleCA", request.get("certificate_authority_name").getAsString());
	}

	@Test
	public void waitingForApprovalGivesRequestIdAndNoFile() throws Exception {
		// EJBCA's 202 for a request that needs approval, as sent by EJBCA 9.10
		server.respondWith(202, "{\"status_code\":202,\"info_message\":\"Request with Id '1877991787' is still waiting "
				+ "for approval\",\"request_id\":1877991787}");
		final Path destination = newDirectory();
		try (LogCapture log = new LogCapture(FinalizeEnrollmentCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new FinalizeEnrollmentCommand(), "--requestid",
					"1877991787", "--responseformat", "P12", "--password", "foo123", "--destination", destination.toString()));
			assertEquals("""
                    The request is waiting for approval: Request with Id '1877991787' is still waiting for approval
                    Approval request ID: 1877991787. When it has been approved, run 'certificate finalize --requestid \
                    1877991787' to get the certificate or keystore.
                    """, log.getOutput());
		}
		try (var files = Files.list(destination)) {
			assertEquals(0, files.count(), "Nothing must be written");
		}
	}

	@Test
	public void rejectedEnrollmentIsFunctionalFailure() throws Exception {
		server.respondWith(400, "{\"error_code\":400,\"error_message\":\"Wrong username or password\"}");
		try (LogCapture log = new LogCapture(CertificateRequestCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new CertificateRequestCommand(), "--requestfile", csrFile,
					"--username", USERNAME, "--password", "wrong", "--ca", "ExampleCA", "--destination",
					newDirectory().toString()));
			assertEquals("EJBCA returned HTTP status 400: Wrong username or password\n", log.getOutput());
		}
	}

	@Test
	public void missingRequestFileIsCliFailure() {
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, run(new CertificateRequestCommand(), "--requestfile",
				tempDir.resolve("does-not-exist.csr").toString(), "--username", USERNAME, "--password", "foo123", "--ca",
				"ExampleCA"));
		assertEquals(requests, server.getRequestCount(), "Nothing must be sent");
	}

	@Test
	public void missingPasswordIsCliFailure() {
		assertEquals(CommandResult.CLI_FAILURE, run(new CertificateRequestCommand(), "--requestfile", csrFile,
				"--username", USERNAME, "--ca", "ExampleCA"));
	}

	private static String derResponse(final boolean withChain) throws Exception {
		return "{\"certificate\":\"" + toBase64(certificate) + "\",\"serial_number\":\"1A2B3C\",\"response_format\":\"DER\""
				+ (withChain ? ",\"certificate_chain\":[\"" + toBase64(caCertificate) + "\"]" : "") + "}";
	}
}
