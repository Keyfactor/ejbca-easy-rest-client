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
import static org.junit.jupiter.api.Assertions.assertNull;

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
 * Tests {@link GetStatusCommand} against a local HTTPS server.
 */
public class GetStatusCommandUnitTest {

	private static final String STATUS_RESPONSE = "{\"status\":\"OK\",\"version\":\"1.0\",\"revision\":\"EJBCA 9.9.9\"}";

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
	public void respondWithStatus() {
		server.respondWith(200, STATUS_RESPONSE);
	}

	@Test
	public void defaultResourceIsCertificateV2() {
		assertEquals(CommandResult.SUCCESS, runStatus());
		assertEquals("GET", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v2/certificate/status", server.getLastRawPath());
	}

	@Test
	public void givenResourceIsChecked() {
		assertEquals(CommandResult.SUCCESS, runStatus("--resource", "v1/ca_management"));
		assertEquals("/ejbca/ejbca-rest-api/v1/ca_management/status", server.getLastRawPath());
	}

	@Test
	public void unknownResourceIsCliFailureWithoutRequest() {
		final int requestsBefore = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, runStatus("--resource", "v1/unknown"));
		assertEquals(CommandResult.CLI_FAILURE, runStatus("--resource", "v1/ca/../system"));
		assertEquals(requestsBefore, server.getRequestCount());
	}

	@Test
	public void errorStatusIsFunctionalFailure() {
		server.respondWith(404, "{\"error_code\":404,\"error_message\":\"Not found\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, runStatus("--resource", "v1/ssh"));
	}

	@Test
	public void readableOutputShowsStatusAndVersions() {
		try (LogCapture log = new LogCapture(GetStatusCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runStatus("--resource", "v1/ca"));
			assertEquals("""
                    Status of the v1/ca REST resource: OK
                    REST resource version: 1.0
                    Current version of EJBCA is: EJBCA 9.9.9
                    """, log.getOutput());
		}
	}

	@Test
	public void jsonOutputPrintsRawResponseOnly() {
		try (LogCapture log = new LogCapture(GetStatusCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runStatus("--json"));
			assertEquals(STATUS_RESPONSE + "\n", log.getOutput());
		}
	}

	@Test
	public void errorMessageFromEjbcaIsPrinted() {
		server.respondWith(404, "{\"error_code\":404,\"error_message\":\"Resource not found\"}");
		try (LogCapture log = new LogCapture(GetStatusCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runStatus("--json"));
			assertEquals("EJBCA returned HTTP status 404: Resource not found\n", log.getOutput());
		}
	}

	@Test
	public void malformedStatusResponseIsFunctionalFailure() {
		server.respondWith(200, "not json");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, runStatus());
	}

	@Test
	public void everyResourceHasOneStatusEndpoint() {
		// The twelve status endpoints in the EJBCA REST API
		assertEquals(12, GetStatusCommand.RESOURCES.size());
		assertEquals(12, GetStatusCommand.RESOURCES.stream().distinct().count());
		assertNull(GetStatusCommand.RESOURCES.stream().filter(r -> !r.matches("v[12]/[a-z_]+")).findFirst().orElse(null));
	}

	private static CommandResult runStatus(final String... extraArguments) {
		final List<String> arguments = new ArrayList<>(Arrays.asList("--authkeystore", server.getClientKeystore(),
				"--authkeystorepass", LocalRestServer.PASSWORD, "--hostname", server.getHostname(),
				"--trust-authkeystore-chain"));
		arguments.addAll(Arrays.asList(extraArguments));
		return new GetStatusCommand().execute(arguments.toArray(new String[0]));
	}
}
