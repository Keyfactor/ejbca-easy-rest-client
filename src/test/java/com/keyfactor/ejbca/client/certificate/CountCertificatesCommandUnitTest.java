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

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;

import com.keyfactor.ejbca.client.LogCapture;

/**
 * Tests {@link CountCertificatesCommand} against a local HTTPS server.
 */
public class CountCertificatesCommandUnitTest extends CertificateCommandUnitTestBase {

	@Test
	public void countOfAllCertificates() {
		server.respondWith(200, "{\"count\":17}");
		try (LogCapture log = new LogCapture(CountCertificatesCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new CountCertificatesCommand()));
			assertEquals("Current database contains 17 certificates.\n", log.getOutput());
		}
		assertEquals("GET", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v2/certificate/count", server.getLastRawPath());
		assertEquals("isActive=false", server.getLastRawQuery());
	}

	@Test
	public void countOfActiveCertificates() {
		server.respondWith(200, "{\"count\":5}");
		try (LogCapture log = new LogCapture(CountCertificatesCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new CountCertificatesCommand(), "--onlyActive"));
			assertEquals("Current database contains 5 active certificates.\n", log.getOutput());
		}
		assertEquals("isActive=true", server.getLastRawQuery());
	}

	@Test
	public void responseWithoutACountIsAFunctionalFailure() {
		server.respondWith(200, "{}");
		try (LogCapture log = new LogCapture(CountCertificatesCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new CountCertificatesCommand()));
			assertEquals("The response from EJBCA does not contain a count.\n", log.getOutput());
		}
	}

	@Test
	public void failedCountIsAFunctionalFailure() {
		server.respondWith(403, "{\"error_code\":403,\"error_message\":\"Not authorized\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new CountCertificatesCommand()));
	}
}
