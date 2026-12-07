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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Tests {@link RevokeCommand} against a local HTTPS server.
 */
public class RevokeCommandUnitTest {

	private static final String ISSUER_DN = "CN=Example CA,O=Example,C=SE";
	private static final String ENCODED_ISSUER_DN = "CN%3DExample%20CA%2CO%3DExample%2CC%3DSE";
	private static final String SERIAL_NUMBER = "1A2B3C";

	@TempDir
	static Path tempDir;

	private static LocalRestServer server;

	@BeforeAll
	public static void setUp() throws Exception {
		server = new LocalRestServer(tempDir);
	}

	@AfterAll
	public static void tearDown() {
		if (server != null) {
			server.close();
		}
	}

	@BeforeEach
	public void respondWithSuccess() {
		server.respondWith(200, "{\"revoked\":true}");
	}

	@Test
	public void issuerDnIsEncodedAsOnePathSegment() {
		assertEquals(CommandResult.SUCCESS, runRevoke());
		assertEquals("PUT", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/" + ENCODED_ISSUER_DN + "/" + SERIAL_NUMBER + "/revoke",
				server.getLastRawPath());
		assertEquals("{}", server.getLastBody());
	}

	@Test
	public void noDateIsSentWithoutDateArgument() {
		// A client-side "now" is back-dated as far as EJBCA is concerned, so EJBCA must pick the time itself
		assertEquals(CommandResult.SUCCESS, runRevoke());
		assertEquals("reason=UNSPECIFIED", server.getLastRawQuery());
	}

	@Test
	public void dateWithPositiveOffsetIsSentWithUppercasePercentEncoding() {
		assertEquals(CommandResult.SUCCESS,
				runRevoke("--reason", "KEY_COMPROMISE", "--date", "2026-12-02T11:21:44+01:00"));
		assertEquals("reason=KEY_COMPROMISE&date=2026-12-02T11%3A21%3A44%2B01%3A00", server.getLastRawQuery());
	}

	@Test
	public void rejectedRevocationIsFunctionalFailure() {
		server.respondWith(422, "{\"error_code\":422,\"error_message\":\"Back dated revocation not allowed\"}");
		try (LogCapture log = new LogCapture(RevokeCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runRevoke("--date", "2018-06-15T14:07:09Z"));
			assertEquals("EJBCA returned HTTP status 422: Back dated revocation not allowed\n", log.getOutput());
		}
	}

	@Test
	public void notFoundIsFunctionalFailure() {
		server.respondWith(404, "{\"error_code\":404,\"error_message\":\"Certificate not found\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, runRevoke());
	}

	@Test
	public void revocationWaitingForApprovalIsFunctionalFailureWithTheRequestId() {
		server.respondWith(202, "{\"info_message\":\"The request is waiting for approval\",\"request_id\":42}");
		try (LogCapture log = new LogCapture(RevokeCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runRevoke());
			assertTrue(log.getOutput().contains("Approval request ID: 42."), log.getOutput());
			assertFalse(log.getOutput().contains("succesfully revoked"), log.getOutput());
		}
	}

	@Test
	public void missingCertificateFileIsCliFailureWithoutARequest() {
		// Before the fix this was an IllegalStateException with a stack trace
		final int requests = server.getRequestCount();
		final String missing = tempDir.resolve("missing.pem").toString();
		try (LogCapture log = new LogCapture(RevokeCommand.class)) {
			assertEquals(CommandResult.CLI_FAILURE, new RevokeCommand().execute("--authkeystore",
					server.getClientKeystore(), "--authkeystorepass", LocalRestServer.PASSWORD, "--hostname",
					server.getHostname(), "--trust-authkeystore-chain", "--certificate", missing));
			assertEquals("Certificate file " + missing + " was not found.\n", log.getOutput());
		}
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void issuerWithoutSerialNumberIsCliFailureThatNamesBoth() {
		final int requests = server.getRequestCount();
		try (LogCapture log = new LogCapture(RevokeCommand.class)) {
			assertEquals(CommandResult.CLI_FAILURE, new RevokeCommand().execute("--authkeystore",
					server.getClientKeystore(), "--authkeystorepass", LocalRestServer.PASSWORD, "--hostname",
					server.getHostname(), "--trust-authkeystore-chain", "--issuer", ISSUER_DN));
			assertEquals("Either --certificate, or both --issuer and --serialnumber, must be defined.\n",
					log.getOutput());
		}
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void certificateFileTogetherWithSerialNumberIsCliFailure() {
		final int requests = server.getRequestCount();
		try (LogCapture log = new LogCapture(RevokeCommand.class)) {
			assertEquals(CommandResult.CLI_FAILURE, runRevoke("--certificate", tempDir.resolve("cert.pem").toString()));
			assertEquals("Cannot define both (--serialnumber + --issuer) and --certificate\n", log.getOutput());
		}
		assertEquals(requests, server.getRequestCount());
	}

	private static CommandResult runRevoke(final String... extraArguments) {
		final List<String> arguments = new ArrayList<>(Arrays.asList("--authkeystore", server.getClientKeystore(),
				"--authkeystorepass", LocalRestServer.PASSWORD, "--hostname", server.getHostname(),
				"--trust-authkeystore-chain", "--issuer", ISSUER_DN, "--serialnumber", SERIAL_NUMBER));
		arguments.addAll(Arrays.asList(extraArguments));
		return new RevokeCommand().execute(arguments.toArray(new String[0]));
	}
}
