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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.stream.Stream;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.keyfactor.ejbca.client.LocalRestServer;

/**
 * Tests {@link GetLatestCrlCommand} against a local HTTPS server.
 */
public class GetLatestCrlCommandUnitTest {

	/** Stands in for a DER CRL; the command writes the decoded bytes without parsing them. */
	private static final byte[] CRL_BYTES = "not a real CRL".getBytes(StandardCharsets.UTF_8);

	@TempDir
	static Path tempDir;

	private static LocalRestServer server;

	@BeforeAll
	public static void setUp() throws Exception {
		server = new LocalRestServer(tempDir);
		server.respondWith(200, "{\"response_format\":\"DER\",\"crl\":\"" + Base64.getEncoder().encodeToString(CRL_BYTES)
				+ "\"}");
	}

	@AfterAll
	public static void tearDown() {
		if (server != null) {
			server.close();
		}
	}

	@Test
	public void crlIsWrittenToDestinationNamedAfterIssuer() throws IOException {
		final Path destination = Files.createDirectory(tempDir.resolve("plain"));
		assertEquals(CommandResult.SUCCESS, downloadCrl("CN=Example CA,O=Example,C=SE", destination));
		assertArrayEquals(CRL_BYTES, Files.readAllBytes(destination.resolve("CN=Example CA,O=Example,C=SE.crl")));
	}

	@Test
	public void unsafeCharactersInIssuerDnAreReplacedAsDocumented() throws IOException {
		// The example in the help text and README
		final Path destination = Files.createDirectory(tempDir.resolve("documented"));
		assertEquals(CommandResult.SUCCESS, downloadCrl("CN=Example CA,O=AT&T,C=SE", destination));
		assertArrayEquals(CRL_BYTES, Files.readAllBytes(destination.resolve("CN=Example CA,O=AT_T,C=SE.crl")));
	}

	@Test
	public void issuerDnCanNotWriteOutsideDestination() throws IOException {
		final Path parent = Files.createDirectory(tempDir.resolve("traversal"));
		final Path destination = Files.createDirectory(parent.resolve("destination"));
		assertEquals(CommandResult.SUCCESS, downloadCrl("CN=../../evil", destination));
		// Before the fix this wrote <parent>/evil.crl
		assertFalse(Files.exists(parent.resolve("evil.crl")));
		try (Stream<Path> files = Files.list(destination)) {
			assertArrayEquals(new Object[] { destination.resolve("CN=.._.._evil.crl") }, files.toArray());
		}
		assertArrayEquals(CRL_BYTES, Files.readAllBytes(destination.resolve("CN=.._.._evil.crl")));
	}

	@Test
	public void missingDestinationDirectoryIsAnError() {
		assertEquals(CommandResult.CLI_FAILURE, downloadCrl("CN=Example CA", tempDir.resolve("does-not-exist")));
	}

	private static CommandResult downloadCrl(final String issuerDn, final Path destination) {
		return new GetLatestCrlCommand().execute("--authkeystore", server.getClientKeystore(), "--authkeystorepass",
				LocalRestServer.PASSWORD, "--hostname", server.getHostname(), "--trust-authkeystore-chain",
				"--issuerdn", issuerDn, "--destination", destination.toString());
	}
}
