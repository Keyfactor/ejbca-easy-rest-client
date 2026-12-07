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
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;

/**
 * Tests the argument handling that every command gets from {@link ErceCommandBase}.
 */
public class ErceCommandBaseUnitTest {

	@Test
	public void argumentsWithoutAPasswordPromptAreNotReportedAsAMissingConsole() {
		try (LogCapture log = new LogCapture(GetStatusCommand.class)) {
			assertEquals(CommandResult.CLI_FAILURE, new GetStatusCommand().execute("--hostname", "ejbca.example.com:8443"));
			assertTrue(!log.getOutput().contains("no console"), log.getOutput());
		}
	}

	@Test
	public void passwordPromptWithoutAConsoleIsAnErrorAndNotAnException() {
		// As in a script or a CI job. With a console the command would wait for input, so the test is skipped.
		assumeTrue(System.console() == null);
		try (LogCapture log = new LogCapture(GetStatusCommand.class)) {
			assertEquals(CommandResult.CLI_FAILURE, new GetStatusCommand().execute("--authkeystore", "admin.p12", "-akp",
					"--hostname", "ejbca.example.com:8443"));
			assertTrue(log.getOutput().startsWith("A password prompt was requested, but there is no console"),
					log.getOutput());
		}
	}
}
