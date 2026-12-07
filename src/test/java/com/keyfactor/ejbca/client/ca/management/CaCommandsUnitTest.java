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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;

import com.keyfactor.ejbca.client.LogCapture;
import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;

/**
 * Tests the <code>ca</code> commands that predate the shared request helpers (activate, deactivate, downloadcert,
 * createcrl and listcas) against a local HTTPS server: the request they send, and that a failure gives a non-zero
 * exit code.
 */
public class CaCommandsUnitTest extends CertificateCommandUnitTestBase {

	private static final String NOT_FOUND = "{\"error_code\":404,\"error_message\":\"CA doesn't exist\"}";
	private static final String WAITING = "{\"info_message\":\"The request is waiting for approval\",\"request_id\":42}";

	@Test
	public void activateCallsTheActivateEndpointWithTheNameAsOnePathSegment() {
		server.respondWith(200, "");
		try (LogCapture log = new LogCapture(ActivateCaCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ActivateCaCommand(), "--name", "Management CA"));
			assertEquals("CA with name 'Management CA' was activated.\n", log.getOutput());
		}
		assertEquals("PUT", server.getLastMethod());
		// A space must be %20: JAX-RS reads a '+' in a path as a literal '+'
		assertEquals("/ejbca/ejbca-rest-api/v1/ca_management/Management%20CA/activate", server.getLastRawPath());
		assertEquals("activate", new ActivateCaCommand().getMainCommand());
	}

	@Test
	public void deactivateCallsTheDeactivateEndpoint() {
		server.respondWith(200, "");
		try (LogCapture log = new LogCapture(DeactivateCaCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new DeactivateCaCommand(), "--name", "Management CA"));
			assertEquals("CA with name 'Management CA' was deactivated.\n", log.getOutput());
		}
		assertEquals("PUT", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/ca_management/Management%20CA/deactivate", server.getLastRawPath());
		assertEquals("deactivate", new DeactivateCaCommand().getMainCommand());
	}

	@Test
	public void activateOfAnUnknownCaIsAFunctionalFailure() {
		server.respondWith(404, NOT_FOUND);
		try (LogCapture log = new LogCapture(ActivateCaCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new ActivateCaCommand(), "--name", "Missing"));
			assertEquals("EJBCA returned HTTP status 404: CA doesn't exist\n", log.getOutput());
		}
	}

	@Test
	public void deactivateThatFailsOnTheServerIsAFunctionalFailure() {
		server.respondWith(500, "{\"error_code\":500,\"error_message\":\"General failure.\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new DeactivateCaCommand(), "--name", "Example CA"));
	}

	@Test
	public void activateWaitingForApprovalIsAFunctionalFailureWithTheRequestId() {
		server.respondWith(202, WAITING);
		try (LogCapture log = new LogCapture(ActivateCaCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new ActivateCaCommand(), "--name", "Example CA"));
			assertTrue(log.getOutput().contains("Approval request ID: 42."), log.getOutput());
			assertTrue(!log.getOutput().contains("was activated"), log.getOutput());
		}
	}

	@Test
	public void downloadCertEncodesTheSubjectDnAndPrintsTheChain() {
		server.respondWith(200, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
		try (LogCapture log = new LogCapture(DownloadCaCertificateCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new DownloadCaCertificateCommand(), "--subjectdn", ISSUER_DN));
			assertTrue(log.getOutput().contains("-----BEGIN CERTIFICATE-----\nAAAA"), log.getOutput());
		}
		assertEquals("GET", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/ca/" + ENCODED_ISSUER_DN + "/certificate/download",
				server.getLastRawPath());
	}

	@Test
	public void downloadCertOfAnUnknownCaIsAFunctionalFailure() {
		server.respondWith(404, NOT_FOUND);
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new DownloadCaCertificateCommand(), "--subjectdn", ISSUER_DN));
	}

	@Test
	public void createCrlEncodesTheIssuerDnAndReportsTheVersions() {
		server.respondWith(200, "{\"issuer_dn\":\"" + ISSUER_DN + "\",\"latest_crl_version\":7,"
				+ "\"latest_delta_crl_version\":0,\"all_success\":true}");
		try (LogCapture log = new LogCapture(CreateCrlCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new CreateCrlCommand(), "--issuerdn", ISSUER_DN));
			assertEquals("Updated CRL for CA with Subject DN '" + ISSUER_DN + "'\nLatest CRL Version: 7\n",
					log.getOutput());
		}
		assertEquals("POST", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/ca/" + ENCODED_ISSUER_DN + "/createcrl", server.getLastRawPath());
		assertEquals("deltacrl=false", server.getLastRawQuery());
		assertEquals("", server.getLastBody());
	}

	@Test
	public void createDeltaCrlSetsTheQueryParameter() {
		server.respondWith(200, "{\"issuer_dn\":\"" + ISSUER_DN + "\",\"latest_crl_version\":7,"
				+ "\"latest_delta_crl_version\":8,\"all_success\":true}");
		try (LogCapture log = new LogCapture(CreateCrlCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new CreateCrlCommand(), "--issuerdn", ISSUER_DN, "--delta"));
			assertTrue(log.getOutput().contains("Latest Delta CRL version: 8"), log.getOutput());
		}
		assertEquals("deltacrl=true", server.getLastRawQuery());
	}

	@Test
	public void createCrlWithoutAVersionInTheResponsePrintsNone() {
		server.respondWith(200, "{\"issuer_dn\":\"" + ISSUER_DN + "\",\"all_success\":true}");
		try (LogCapture log = new LogCapture(CreateCrlCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new CreateCrlCommand(), "--issuerdn", ISSUER_DN));
			assertEquals("Updated CRL for CA with Subject DN '" + ISSUER_DN + "'\n", log.getOutput());
		}
	}

	@Test
	public void createCrlThatDidNotSucceedIsAFunctionalFailure() {
		server.respondWith(200, "{\"issuer_dn\":\"" + ISSUER_DN + "\",\"all_success\":false}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new CreateCrlCommand(), "--issuerdn", ISSUER_DN));
	}

	@Test
	public void createCrlForAnUnknownCaIsAFunctionalFailure() {
		server.respondWith(404, NOT_FOUND);
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new CreateCrlCommand(), "--issuerdn", ISSUER_DN));
	}

	@Test
	public void listCasPrintsEveryCa() {
		server.respondWith(200, "{\"certificate_authorities\":[{\"id\":12345,\"name\":\"Example CA\",\"subject_dn\":\""
				+ ISSUER_DN + "\",\"issuer_dn\":\"" + ISSUER_DN + "\",\"expiration_date\":\"2036-12-07T10:00:00Z\","
				+ "\"external\":false}]}");
		try (LogCapture log = new LogCapture(ListCaCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ListCaCommand()));
			assertTrue(log.getOutput().contains("Example CA"), log.getOutput());
			assertTrue(log.getOutput().contains("12345"), log.getOutput());
			assertTrue(log.getOutput().contains("2036-12-07T10:00:00Z"), log.getOutput());
		}
		assertEquals("GET", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/ca", server.getLastRawPath());
		assertNull(server.getLastRawQuery());
	}

	@Test
	public void listCasThatIsDeniedIsAFunctionalFailure() {
		server.respondWith(403, "{\"error_code\":403,\"error_message\":\"Not authorized to resource /ca.\"}");
		try (LogCapture log = new LogCapture(ListCaCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new ListCaCommand()));
			assertEquals("EJBCA returned HTTP status 403: Not authorized to resource /ca.\n", log.getOutput());
		}
	}
}
