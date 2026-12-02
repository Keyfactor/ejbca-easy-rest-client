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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.security.cert.X509Certificate;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.LogCapture;

/**
 * Tests the commands that look up certificates, or change their state, against a local HTTPS server.
 */
public class CertificateQueryCommandsUnitTest extends CertificateCommandUnitTestBase {

	private static X509Certificate certificate;

	@BeforeAll
	public static void createTestData() throws Exception {
		certificate = createCertificate("CN=Test User,O=Example,C=SE", BigInteger.valueOf(0x1A2B3C));
	}

	@Test
	public void revocationStatusEncodesIssuerDnAsOnePathSegment() {
		server.respondWith(200, "{\"issuer_dn\":\"" + ISSUER_DN + "\",\"serial_number\":\"1A2B3C\",\"revoked\":false}");
		try (LogCapture log = new LogCapture(RevocationStatusCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new RevocationStatusCommand(), "--issuer", ISSUER_DN,
					"--serialnumber", "1A2B3C"));
			assertEquals("Certificate with serial number 1A2B3C from issuer " + ISSUER_DN + " is not revoked.\n",
					log.getOutput());
		}
		assertEquals("GET", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/" + ENCODED_ISSUER_DN + "/1A2B3C/revocationstatus",
				server.getLastRawPath());
	}

	@Test
	public void revocationStatusReadsCertificateFile() throws Exception {
		server.respondWith(200, "{\"revoked\":true,\"revocation_reason\":\"KEY_COMPROMISE\","
				+ "\"revocation_date\":\"2026-06-15T14:07:09Z\"}");
		final String certificateFile = writeFile("certificate.pem", toPem(certificate));
		try (LogCapture log = new LogCapture(RevocationStatusCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new RevocationStatusCommand(), "--certificate", certificateFile));
			assertEquals("Certificate with serial number 1A2B3C from issuer " + ISSUER_DN + " is revoked.\n"
					+ "Revocation reason: KEY_COMPROMISE\nRevocation date: 2026-06-15T14:07:09Z\n", log.getOutput());
		}
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/" + ENCODED_ISSUER_DN + "/1A2B3C/revocationstatus",
				server.getLastRawPath());
	}

	@Test
	public void revocationStatusNeedsExactlyOneWayToChooseTheCertificate() throws Exception {
		final String certificateFile = writeFile("certificate.pem", toPem(certificate));
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, run(new RevocationStatusCommand()));
		assertEquals(CommandResult.CLI_FAILURE, run(new RevocationStatusCommand(), "--issuer", ISSUER_DN));
		assertEquals(CommandResult.CLI_FAILURE, run(new RevocationStatusCommand(), "--issuer", ISSUER_DN,
				"--serialnumber", "1A2B3C", "--certificate", certificateFile));
		assertEquals(requests, server.getRequestCount(), "Nothing must be sent");
	}

	@Test
	public void missingCertificateFileIsCliFailure() {
		// CertTools.getCertsFromPEM(String, Class) throws IllegalStateException for a missing file, which used to escape
		final String missingFile = tempDir.resolve("does-not-exist.pem").toString();
		final int requests = server.getRequestCount();
		try (LogCapture log = new LogCapture(RevocationStatusCommand.class)) {
			assertEquals(CommandResult.CLI_FAILURE, run(new RevocationStatusCommand(), "--certificate", missingFile));
			assertEquals("Certificate file " + missingFile + " was not found.\n", log.getOutput());
		}
		assertEquals(CommandResult.CLI_FAILURE, run(new KeyRecoverCommand(), "--certificate", missingFile));
		assertEquals(CommandResult.CLI_FAILURE, run(new ImportCertificateCommand(), "--certificate", missingFile,
				"--username", "testuser", "--ca", "ExampleCA", "--certificateprofile", "ENDUSER", "--endentityprofile",
				"EMPTY"));
		assertEquals(requests, server.getRequestCount(), "Nothing must be sent");
	}

	@Test
	public void revokedWithoutReasonOrDateShowsDash() {
		server.respondWith(200, "{\"revoked\":true}");
		try (LogCapture log = new LogCapture(RevocationStatusCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new RevocationStatusCommand(), "--issuer", ISSUER_DN,
					"--serialnumber", "1A2B3C"));
			assertTrue(log.getOutput().endsWith("is revoked.\nRevocation reason: -\nRevocation date: -\n"), log.getOutput());
		}
	}

	@Test
	public void unknownCertificateIsFunctionalFailure() {
		server.respondWith(404, "{\"error_code\":404,\"error_message\":\"Certificate was not found\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new RevocationStatusCommand(), "--issuer", ISSUER_DN,
				"--serialnumber", "1A2B3C"));
	}

	@Test
	public void keyRecoverPutsWithoutBody() {
		server.respondWith(200, "");
		assertEquals(CommandResult.SUCCESS, run(new KeyRecoverCommand(), "--issuer", ISSUER_DN, "--serialnumber", "1A2B3C"));
		assertEquals("PUT", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v2/certificate/" + ENCODED_ISSUER_DN + "/1A2B3C/keyrecover",
				server.getLastRawPath());
		assertEquals("", server.getLastBody());
	}

	@Test
	public void keyRecoverWaitingForApprovalIsFunctionalFailure() {
		server.respondWith(202, "{\"status_code\":202,\"info_message\":\"Key recovery request has been added for "
				+ "approval\",\"request_id\":42}");
		try (LogCapture log = new LogCapture(KeyRecoverCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new KeyRecoverCommand(), "--issuer", ISSUER_DN, "--serialnumber", "1A2B3C"));
			assertTrue(log.getOutput().startsWith("The request is waiting for approval: Key recovery request has been "
					+ "added for approval\nApproval request ID: 42."), log.getOutput());
			assertFalse(log.getOutput().contains("was marked for key recovery"), log.getOutput());
		}
	}

	@Test
	public void expiringSendsPaginationAndSaysHowToGetMore() throws Exception {
		server.respondWith(200, "{\"pagination_rest_response_component\":{\"more_results\":true,\"next_offset\":10,"
				+ "\"number_of_results\":5},\"certificates_rest_response\":{\"certificates\":[{\"certificate\":\""
				+ toBase64(certificate) + "\",\"serial_number\":\"1A2B3C\",\"certificate_profile\":\"ENDUSER\"}]}}");
		try (LogCapture log = new LogCapture(ExpiringCertificatesCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ExpiringCertificatesCommand(), "--days", "30", "--offset", "9"));
			final String output = log.getOutput();
			assertTrue(output.startsWith("1A2B3C  CN=Test User,O=Example,C=SE  expires "), output);
			assertTrue(output.contains("certificate profile: ENDUSER, end entity profile: -\n"), output);
			assertTrue(output.endsWith("1 certificate(s) expire within 30 day(s), starting at offset 9.\n"
					+ "5 more. Run again with --offset 10 to list them.\n"), output);
		}
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/expire", server.getLastRawPath());
		assertEquals("days=30&offset=9&maxNumberOfResults=" + ExpiringCertificatesCommand.DEFAULT_MAX_RESULTS,
				server.getLastRawQuery());
	}

	@Test
	public void expiringListsCertificatesThatAreNotX509() throws Exception {
		// EJBCA returns SSH certificates from the same endpoint, labelled DER
		final String sshCertificate = java.util.Base64.getEncoder().encodeToString(
				"ssh-ed25519-cert-v01@openssh.com AAAAexample".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
		server.respondWith(200, "{\"pagination_rest_response_component\":{\"more_results\":false},"
				+ "\"certificates_rest_response\":{\"certificates\":[{\"certificate\":\"" + sshCertificate
				+ "\",\"serial_number\":\"5715084291272349918\"},{\"certificate\":\"" + toBase64(certificate)
				+ "\",\"serial_number\":\"1A2B3C\"}]}}");
		try (LogCapture log = new LogCapture(ExpiringCertificatesCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ExpiringCertificatesCommand(), "--days", "30"));
			final String output = log.getOutput();
			assertTrue(output.startsWith("5715084291272349918  (not an X.509 certificate, use --json to see it)\n"), output);
			assertTrue(output.contains("\n1A2B3C  CN=Test User,O=Example,C=SE  expires "), output);
			assertTrue(output.endsWith("2 certificate(s) expire within 30 day(s).\n"), output);
		}
	}

	@Test
	public void expiringListsEntryWithoutCertificate() {
		server.respondWith(200, "{\"certificates_rest_response\":{\"certificates\":[{\"serial_number\":\"1A2B3C\","
				+ "\"certificate\":null}]}}");
		try (LogCapture log = new LogCapture(ExpiringCertificatesCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ExpiringCertificatesCommand(), "--days", "30"));
			assertEquals("1A2B3C  (EJBCA sent no certificate)\n1 certificate(s) expire within 30 day(s).\n",
					log.getOutput());
		}
	}

	@Test
	public void expiringRejectsDaysThatAreNotPositive() {
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, run(new ExpiringCertificatesCommand(), "--days", "0"));
		assertEquals(CommandResult.CLI_FAILURE, run(new ExpiringCertificatesCommand(), "--days", "many"));
		assertEquals(requests, server.getRequestCount(), "Nothing must be sent");
	}

	@Test
	public void searchSendsOneCriterionPerOption() {
		server.respondWith(200, "{\"certificates\":[{\"serialNumber\":\"1A2B3C\",\"subjectDN\":\"CN=Test User\","
				+ "\"issuerDN\":\"" + ISSUER_DN + "\",\"status\":40,\"expireDate\":0}],"
				+ "\"pagination_summary\":{\"page_size\":25,\"current_page\":2}}");
		try (LogCapture log = new LogCapture(SearchCertificatesCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new SearchCertificatesCommand(), "--subjectdn", "Test", "--match",
					"like", "--ca", "ExampleCA", "--status", "CERT_ACTIVE, CERT_REVOKED", "--expiresbefore",
					"2027-01-01T00:00:00Z", "--page", "2", "--sortby", "expire_date", "--sortorder", "desc"));
			assertEquals("1A2B3C  CN=Test User  Revoked  expires 1970-01-01T00:00:00Z  issuer: " + ISSUER_DN + "\n"
					+ "1 certificate(s) found on page 2.\n", log.getOutput());
		}
		assertEquals("/ejbca/ejbca-rest-api/v2/certificate/search", server.getLastRawPath());
		final JsonObject request = lastRequest();
		final JsonArray criteria = request.getAsJsonArray("criteria");
		assertEquals(5, criteria.size());
		assertCriterion(criteria.get(0).getAsJsonObject(), "SUBJECT_DN", "Test", "LIKE");
		assertCriterion(criteria.get(1).getAsJsonObject(), "CA", "ExampleCA", "EQUAL");
		assertCriterion(criteria.get(2).getAsJsonObject(), "EXPIRE_DATE", "2027-01-01T00:00:00Z", "BEFORE");
		assertCriterion(criteria.get(3).getAsJsonObject(), "STATUS", "CERT_ACTIVE", "EQUAL");
		assertCriterion(criteria.get(4).getAsJsonObject(), "STATUS", "CERT_REVOKED", "EQUAL");
		assertEquals(SearchCertificatesCommand.DEFAULT_PAGE_SIZE,
				request.getAsJsonObject("pagination").get("page_size").getAsInt());
		assertEquals(2, request.getAsJsonObject("pagination").get("current_page").getAsInt());
		assertEquals("EXPIRE_DATE", request.getAsJsonObject("sort").get("property").getAsString());
		assertEquals("DESC", request.getAsJsonObject("sort").get("operation").getAsString());
	}

	@Test
	public void searchWithFullPageSaysHowToGetTheNextPage() {
		// total_certs is the number of certificates up to this page, not the total, so it must not be shown as one
		server.respondWith(200, "{\"certificates\":[{\"serialNumber\":\"1A2B3C\",\"subjectDN\":\"CN=Test User\","
				+ "\"issuerDN\":\"" + ISSUER_DN + "\",\"status\":20}],"
				+ "\"pagination_summary\":{\"page_size\":1,\"current_page\":1,\"total_certs\":1}}");
		try (LogCapture log = new LogCapture(SearchCertificatesCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new SearchCertificatesCommand(), "--username", "testuser",
					"--pagesize", "1"));
			assertTrue(log.getOutput().endsWith("1 certificate(s) found on page 1.\n"
					+ "There may be more. Run again with --page 2 to see the next page.\n"), log.getOutput());
		}
	}

	@Test
	public void searchWithoutCriteriaIsCliFailure() {
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, run(new SearchCertificatesCommand()));
		assertEquals(CommandResult.CLI_FAILURE, run(new SearchCertificatesCommand(), "--username", "testuser",
				"--match", "SOUNDS_LIKE"));
		assertEquals(CommandResult.CLI_FAILURE, run(new SearchCertificatesCommand(), "--username", "testuser",
				"--sortorder", "DESC"));
		assertEquals(requests, server.getRequestCount(), "Nothing must be sent");
	}

	@Test
	public void searchLeavesOutSortWithoutSortBy() {
		server.respondWith(200, "{\"certificates\":[]}");
		assertEquals(CommandResult.SUCCESS, run(new SearchCertificatesCommand(), "--username", "testuser"));
		final JsonObject request = lastRequest();
		assertNull(request.get("sort"));
		assertCriterion(request.getAsJsonArray("criteria").get(0).getAsJsonObject(), "USERNAME", "testuser", "EQUAL");
	}

	@Test
	public void profileNameIsEncodedAsOnePathSegment() {
		server.respondWith(200, "{\"certificate_profile_id\":1,\"available_cas\":[\"ExampleCA\"],"
				+ "\"available_key_algs\":[\"RSA\",\"EC\"],\"available_bit_lenghts\":[2048,3072],\"key_usages\":[0,2],"
				+ "\"validity\":\"2y\"}");
		try (LogCapture log = new LogCapture(CertificateProfileInfoCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new CertificateProfileInfoCommand(), "--name", "Example Profile"));
			final String output = log.getOutput();
			assertTrue(output.contains("Available CAs: ExampleCA\n"), output);
			assertTrue(output.contains("Key algorithms: RSA, EC\n"), output);
			assertTrue(output.contains("Key lengths: 2048, 3072\n"), output);
			assertTrue(output.contains("ECDSA curves: -\n"), output);
			assertFalse(output.contains("Alternative key algorithms"), output);
		}
		assertEquals("/ejbca/ejbca-rest-api/v2/certificate/profile/Example%20Profile", server.getLastRawPath());
	}

	private static void assertCriterion(final JsonObject criterion, final String property, final String value,
			final String operation) {
		assertEquals(property, criterion.get("property").getAsString());
		assertEquals(value, criterion.get("value").getAsString());
		assertEquals(operation, criterion.get("operation").getAsString());
	}
}
