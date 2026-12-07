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
package com.keyfactor.ejbca.client.enroll;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.util.stream.Stream;

import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.LogCapture;
import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;

/**
 * Tests <code>enroll genkeys</code> and <code>enroll withkeys</code> against a local HTTPS server: the request they
 * send, and that a failed enrollment gives a non-zero exit code and writes no files.
 */
public class EnrollCommandsUnitTest extends CertificateCommandUnitTestBase {

	private static final String[] ENROLLMENT = { "--ca", "ServerCA", "--endentityprofile", "Server",
			"--certificateprofile", "Server", "--subjectdn", "CN=server01.example.com", "--subjectaltname",
			"dnsName=server01.example.com", "--username", "server01", "--password", "foo123" };

	@Test
	public void genKeysWritesTheCertificateAndAKeystore() throws Exception {
		server.respondWith(201, "{\"certificate\":\"" + toBase64(createCertificate("CN=server01.example.com",
				BigInteger.TEN)) + "\",\"response_format\":\"DER\"}");
		final Path destination = newDirectory();
		assertEquals(CommandResult.SUCCESS, genKeys(destination));
		assertEquals("POST", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/pkcs10enroll", server.getLastRawPath());
		assertTrue(server.getLastContentType().startsWith("application/json"), server.getLastContentType());
		final JsonObject request = lastRequest();
		assertTrue(request.get("certificate_request").getAsString().startsWith("-----BEGIN CERTIFICATE REQUEST-----"));
		assertEquals("ServerCA", request.get("certificate_authority_name").getAsString());
		assertEquals("Server", request.get("end_entity_profile_name").getAsString());
		assertEquals("Server", request.get("certificate_profile_name").getAsString());
		assertEquals("server01", request.get("username").getAsString());
		assertEquals("foo123", request.get("password").getAsString());
		assertTrue(Files.readString(destination.resolve("server01.pem")).contains("-----BEGIN CERTIFICATE-----"));
		assertTrue(Files.size(destination.resolve("server01.p12")) > 0);
		assertOwnerOnly(destination.resolve("server01.p12"));
	}

	@Test
	public void rejectedEnrollmentIsAFunctionalFailureAndWritesNothing() throws Exception {
		// Before the fix this gave a stack trace from building a keystore without a certificate
		server.respondWith(400, "{\"error_code\":400,\"error_message\":\"Subject alternative name is not allowed\"}");
		final Path destination = newDirectory();
		try (LogCapture log = new LogCapture(EnrollGenKeysCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, genKeys(destination));
			assertEquals("EJBCA returned HTTP status 400: Subject alternative name is not allowed\n", log.getOutput());
		}
		assertEmpty(destination);
	}

	@Test
	public void enrollmentWaitingForApprovalIsAFunctionalFailureWithTheRequestId() throws Exception {
		server.respondWith(202, "{\"info_message\":\"The request is waiting for approval\",\"request_id\":42}");
		final Path destination = newDirectory();
		try (LogCapture log = new LogCapture(EnrollGenKeysCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, genKeys(destination));
			assertTrue(log.getOutput().contains("certificate finalize --requestid 42"), log.getOutput());
			assertTrue(log.getOutput().contains("server01-key.pem"), log.getOutput());
		}
		// The key of the pending request is kept, and nothing else is written
		final Path keyFile = destination.resolve("server01-key.pem");
		assertTrue(Files.readString(keyFile).startsWith("-----BEGIN PRIVATE KEY-----"));
		assertOwnerOnly(keyFile);
		try (Stream<Path> files = Files.list(destination)) {
			assertEquals(1, files.count());
		}
		// The key is the one the certificate request was made for
		final PKCS10CertificationRequest csr;
		try (PEMParser parser = new PEMParser(new StringReader(
				lastRequest().get("certificate_request").getAsString()))) {
			csr = (PKCS10CertificationRequest) parser.readObject();
		}
		final PublicKey requested = new JcaPEMKeyConverter().getPublicKey(csr.getSubjectPublicKeyInfo());
		final ECPrivateKey saved = (ECPrivateKey) EnrollWithKeypairCommand.readPrivateKey(keyFile.toString());
		assertEquals(saved.getParams().getOrder(), ((ECPublicKey) requested).getParams().getOrder());
		final Signature signer = Signature.getInstance("SHA256withECDSA");
		signer.initSign(saved);
		signer.update(new byte[] { 1, 2, 3 });
		final byte[] signature = signer.sign();
		final Signature verifier = Signature.getInstance("SHA256withECDSA");
		verifier.initVerify(requested);
		verifier.update(new byte[] { 1, 2, 3 });
		assertTrue(verifier.verify(signature), "The saved key does not match the certificate request");
	}

	@Test
	public void keystoreIsWrittenEvenIfTheCertificateFileCanNotBe() throws Exception {
		// The certificate was issued, so its private key must not be lost
		server.respondWith(201, "{\"certificate\":\"" + toBase64(createCertificate("CN=server01.example.com",
				BigInteger.TEN)) + "\"}");
		final Path destination = newDirectory();
		Files.createDirectory(destination.resolve("server01.pem"));
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, genKeys(destination));
		assertTrue(Files.size(destination.resolve("server01.p12")) > 0);
	}

	@Test
	public void invalidSubjectDnSendsNoRequest() throws Exception {
		final int requests = server.getRequestCount();
		final Path destination = newDirectory();
		final String[] arguments = { "--ca", "ServerCA", "--endentityprofile", "Server", "--certificateprofile", "Server",
				"--subjectdn", "server01.example.com", "--subjectaltname", "dnsName=server01.example.com", "--username",
				"server01", "--password", "foo123", "--destination", destination.toString(), "--keyalg", "EC",
				"--keyspec", "secp256r1" };
		try (LogCapture log = new LogCapture(EnrollGenKeysCommand.class)) {
			assertEquals(CommandResult.CLI_FAILURE, run(new EnrollGenKeysCommand(), arguments));
			assertTrue(log.getOutput().startsWith("--subjectdn 'server01.example.com' is not a valid DN"),
					log.getOutput());
		}
		assertEquals(requests, server.getRequestCount());
		assertEmpty(destination);
	}

	@Test
	public void withKeysAndKeyFilesThatAreNotPemSendsNoRequest() throws Exception {
		final int requests = server.getRequestCount();
		final Path destination = newDirectory();
		final String notPem = writeFile("key.der", "not a PEM file");
		final String[] arguments = Stream.concat(Stream.of(ENROLLMENT), Stream.of("--destination", destination.toString(),
				"--pubkey", notPem, "--privkey", notPem)).toArray(String[]::new);
		try (LogCapture log = new LogCapture(EnrollWithKeypairCommand.class)) {
			assertEquals(CommandResult.CLI_FAILURE, run(new EnrollWithKeypairCommand(), arguments));
			assertEquals("Could not create the certificate request: Public key file " + notPem + " is not a PEM file.\n",
					log.getOutput());
		}
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void privateKeyFileThatIsNotPemIsAnIoException() throws Exception {
		final String notPem = writeFile("key.der", "not a PEM file");
		final IOException e = assertThrows(IOException.class, () -> EnrollWithKeypairCommand.readPrivateKey(notPem));
		assertEquals("Private key file " + notPem + " is not a PEM file.", e.getMessage());
	}

	@Test
	public void responseWithoutACertificateIsAFunctionalFailure() throws Exception {
		server.respondWith(200, "{}");
		final Path destination = newDirectory();
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, genKeys(destination));
		assertEmpty(destination);
	}

	@Test
	public void withKeysAndAMissingKeyFileSendsNoRequest() throws Exception {
		final int requests = server.getRequestCount();
		final Path destination = newDirectory();
		final String[] arguments = Stream.concat(Stream.of(ENROLLMENT), Stream.of("--destination", destination.toString(),
				"--pubkey", destination.resolve("missing-public.pem").toString(), "--privkey",
				destination.resolve("missing-private.pem").toString())).toArray(String[]::new);
		try (LogCapture log = new LogCapture(EnrollWithKeypairCommand.class)) {
			assertEquals(CommandResult.CLI_FAILURE, run(new EnrollWithKeypairCommand(), arguments));
			assertTrue(log.getOutput().startsWith("Could not create the certificate request: "), log.getOutput());
		}
		assertEquals(requests, server.getRequestCount());
	}

	private static CommandResult genKeys(final Path destination) {
		final String[] arguments = Stream.concat(Stream.of(ENROLLMENT),
				Stream.of("--destination", destination.toString(), "--keyalg", "EC", "--keyspec", "secp256r1"))
				.toArray(String[]::new);
		return run(new EnrollGenKeysCommand(), arguments);
	}

	/** Files that hold a private key must be readable by their owner only, where the file system can say. */
	private static void assertOwnerOnly(final Path file) throws IOException {
		if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
			assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
		}
	}

	private static void assertEmpty(final Path directory) throws Exception {
		try (Stream<Path> files = Files.list(directory)) {
			assertFalse(files.findAny().isPresent(), "Files were written to " + directory);
		}
	}
}
