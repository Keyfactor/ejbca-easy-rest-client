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
package com.keyfactor.ejbca.client.system;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;

import com.keyfactor.ejbca.client.LogCapture;
import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;

/**
 * Tests {@link RunServiceCommand} against a local HTTPS server.
 */
public class RunServiceCommandUnitTest extends CertificateCommandUnitTestBase {

	@Test
	public void serviceNameIsEncodedInThePath() {
		server.respondWith(200, "");
		assertEquals(CommandResult.SUCCESS, run(new RunServiceCommand(), "--name", "Daily CRL Updater"));
		assertEquals("PUT", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/system/service/Daily%20CRL%20Updater/run", server.getLastRawPath());
	}

	@Test
	public void blankNameIsRejectedWithoutARequest() {
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, run(new RunServiceCommand(), "--name", " "));
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void missingServiceGivesFailureWithEjbcasMessage() {
		server.respondWith(404,
				"{\"error_code\":404,\"error_message\":\"The following service could not be found: Missing\"}");
		try (LogCapture log = new LogCapture(RunServiceCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new RunServiceCommand(), "--name", "Missing"));
			assertTrue(log.getOutput().contains("The following service could not be found: Missing"), log.getOutput());
		}
	}

	@Test
	public void serviceThatDidNotRunGivesFailureWithEjbcasMessage() {
		final String message = "The service Busy did not run because there were no changes to be made or due to the "
				+ "same service already running. See server log.";
		server.respondWith(409, "{\"error_code\":409,\"error_message\":\"" + message + "\"}");
		try (LogCapture log = new LogCapture(RunServiceCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new RunServiceCommand(), "--name", "Busy"));
			assertTrue(log.getOutput().contains(message), log.getOutput());
		}
	}
}
