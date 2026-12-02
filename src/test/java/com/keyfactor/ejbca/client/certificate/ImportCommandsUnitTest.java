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

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.Base64;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.LogCapture;

/**
 * Tests the certificate and keystore import commands against a local HTTPS server. EJBCA answers 207 when some of
 * the items failed, which must give a non-zero exit code.
 */
public class ImportCommandsUnitTest extends CertificateCommandUnitTestBase {

	private static X509Certificate certificate;
	private static String certificateFile;

	@BeforeAll
	public static void createTestData() throws Exception {
		certificate = createCertificate("CN=Test User,O=Example,C=SE", BigInteger.valueOf(0x1A2B3C));
		certificateFile = writeFile("certificate.pem", toPem(certificate));
	}

	@Test
	public void importSendsCertificateAsBase64Der() throws Exception {
		server.respondWith(200, "{\"message\":\"All certificates were imported successfully.\",\"results\":[{\"index\":0,"
				+ "\"username\":\"testuser\",\"success\":true,\"certificate_serial_number\":\"1A2B3C\",\"issuer_dn\":\""
				+ ISSUER_DN + "\",\"status\":\"ACTIVE\"}]}");
		try (LogCapture log = new LogCapture(ImportCertificateCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runImport());
			assertEquals("Certificate with serial number 1A2B3C from issuer " + ISSUER_DN
					+ " was imported for testuser with status ACTIVE.\n", log.getOutput());
		}
		assertEquals("/ejbca/ejbca-rest-api/v2/certificate/import", server.getLastRawPath());
		final JsonObject request = lastRequest();
		assertEquals("ExampleCA", request.get("ca_name").getAsString());
		assertEquals("ENDUSER", request.get("certificate_profile").getAsString());
		assertEquals("EMPTY", request.get("end_entity_profile").getAsString());
		assertFalse(request.get("overwrite").getAsBoolean());
		final JsonObject item = request.getAsJsonArray("certificates").get(0).getAsJsonObject();
		assertEquals(toBase64(certificate), item.get("certificate").getAsString());
		assertEquals("testuser", item.get("username").getAsString());
		assertEquals("ACTIVE", item.get("status").getAsString());
		assertFalse(item.has("revocation_reason"), "Options that were left out must not be sent");
	}

	@Test
	public void partlyFailedImportIsFunctionalFailure() {
		server.respondWith(207, "{\"message\":\"1 of 1 certificate(s) failed to import.\",\"results\":[{\"index\":0,"
				+ "\"username\":\"testuser\",\"success\":false,\"error_message\":\"CA does not exist\"}]}");
		try (LogCapture log = new LogCapture(ImportCertificateCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runImport());
			assertEquals("The certificate for testuser was not imported: CA does not exist\n", log.getOutput());
		}
	}

	@Test
	public void importRejectsFileWithMoreThanOneCertificate() throws Exception {
		final String chainFile = writeFile("chain.pem", toPem(certificate) + toPem(certificate));
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, run(new ImportCertificateCommand(), "--certificate", chainFile,
				"--username", "testuser", "--ca", "ExampleCA", "--certificateprofile", "ENDUSER", "--endentityprofile",
				"EMPTY"));
		assertEquals(requests, server.getRequestCount(), "Nothing must be sent");
	}

	@Test
	public void keyImportSendsKeystoreAsBase64() throws Exception {
		final byte[] keystore = "not a real keystore".getBytes(StandardCharsets.US_ASCII);
		final Path keystoreFile = Files.write(newDirectory().resolve("user.p12"), keystore);
		server.respondWith(200, "{\"message\":\"Keystores imported successfully.\"}");
		assertEquals(CommandResult.SUCCESS, runKeyImport(keystoreFile));
		assertEquals("POST", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v2/certificate/" + ENCODED_ISSUER_DN + "/keyimport", server.getLastRawPath());
		final JsonObject request = lastRequest();
		assertEquals("ENDUSER", request.get("certificate_profile_name").getAsString());
		assertEquals("EMPTY", request.get("end_entity_profile_name").getAsString());
		final JsonObject entry = request.getAsJsonArray("keystores").get(0).getAsJsonObject();
		assertEquals("testuser", entry.get("username").getAsString());
		assertEquals("foo123", entry.get("password").getAsString());
		assertArrayEquals(keystore, Base64.getDecoder().decode(entry.get("keystore").getAsString()));
	}

	@Test
	public void partlyFailedKeyImportIsFunctionalFailure() throws Exception {
		final Path keystoreFile = Files.write(newDirectory().resolve("user.p12"), new byte[] { 1, 2, 3 });
		server.respondWith(207, "{\"message\":\"Some imports failed\",\"key_import_failures\":[{\"username\":\"testuser\","
				+ "\"reason\":\"Wrong keystore password\"}]}");
		try (LogCapture log = new LogCapture(KeyImportCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runKeyImport(keystoreFile));
			assertEquals("The keystore for testuser was not imported: Wrong keystore password\n", log.getOutput());
		}
	}

	@Test
	public void keyImportNeedsKeystorePassword() throws Exception {
		final Path keystoreFile = Files.write(newDirectory().resolve("user.p12"), new byte[] { 1, 2, 3 });
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, run(new KeyImportCommand(), "--issuer", ISSUER_DN,
				"--certificateprofile", "ENDUSER", "--endentityprofile", "EMPTY", "--keystore", keystoreFile.toString(),
				"--username", "testuser"));
		assertEquals(requests, server.getRequestCount(), "Nothing must be sent");
	}

	private static CommandResult runImport() {
		return run(new ImportCertificateCommand(), "--certificate", certificateFile, "--username", "testuser", "--ca",
				"ExampleCA", "--certificateprofile", "ENDUSER", "--endentityprofile", "EMPTY");
	}

	private static CommandResult runKeyImport(final Path keystoreFile) {
		return run(new KeyImportCommand(), "--issuer", ISSUER_DN, "--certificateprofile", "ENDUSER",
				"--endentityprofile", "EMPTY", "--keystore", keystoreFile.toString(), "--username", "testuser",
				"--keystorepass", "foo123");
	}
}
