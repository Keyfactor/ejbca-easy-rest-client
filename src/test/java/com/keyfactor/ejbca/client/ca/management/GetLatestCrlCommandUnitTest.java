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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.stream.Stream;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.keyfactor.ejbca.client.LocalRestServer;
import com.keyfactor.ejbca.client.LogCapture;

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
	}

	@BeforeEach
	public void respondWithCrl() {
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
	public void issuerDnIsEncodedAsOnePathSegment() throws IOException {
		assertEquals(CommandResult.SUCCESS,
				downloadCrl("CN=Example CA,O=Example,C=SE", Files.createDirectory(tempDir.resolve("encoded"))));
		// A space must be %20: JAX-RS reads a '+' in a path as a literal '+'
		assertEquals("/ejbca/ejbca-rest-api/v1/ca/CN%3DExample%20CA%2CO%3DExample%2CC%3DSE/getLatestCrl",
				server.getLastRawPath());
		assertEquals("deltaCrl=false", server.getLastRawQuery());
	}

	@Test
	public void partitionIndexAndDeltaAreSentAsQueryParameters() throws IOException {
		// Before the fix the index was appended without '&', so EJBCA never saw it
		assertEquals(CommandResult.SUCCESS, downloadCrl("CN=Example CA", Files.createDirectory(tempDir.resolve("index")),
				"--delta", "--index", "3"));
		assertEquals("deltaCrl=true&crlPartitionIndex=3", server.getLastRawQuery());
	}

	@Test
	public void partitionsAndDeltaCrlsAreWrittenToTheirOwnFiles() throws IOException {
		// With one file name for all of them, each download overwrote the one before
		final Path destination = Files.createDirectory(tempDir.resolve("names"));
		assertEquals(CommandResult.SUCCESS, downloadCrl("CN=Example CA", destination));
		assertEquals(CommandResult.SUCCESS, downloadCrl("CN=Example CA", destination, "--index", "0"));
		assertEquals(CommandResult.SUCCESS, downloadCrl("CN=Example CA", destination, "--delta"));
		assertEquals(CommandResult.SUCCESS, downloadCrl("CN=Example CA", destination, "--index", "1"));
		assertEquals(CommandResult.SUCCESS, downloadCrl("CN=Example CA", destination, "--index", "2", "--delta"));
		try (Stream<Path> files = Files.list(destination)) {
			assertEquals(List.of("CN=Example CA.crl", "CN=Example CA_delta.crl", "CN=Example CA_partition1.crl",
					"CN=Example CA_partition2_delta.crl"),
					files.map(file -> file.getFileName().toString()).sorted().toList());
		}
	}

	@Test
	public void negativePartitionIndexSendsNoRequest() throws IOException {
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, downloadCrl("CN=Example CA",
				Files.createDirectory(tempDir.resolve("negative")), "--index", "-1"));
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void crlWithLineBreaksInTheBase64IsAccepted() throws IOException {
		final String encoded = Base64.getEncoder().encodeToString(CRL_BYTES);
		server.respondWith(200, "{\"response_format\":\"DER\",\"crl\":\"" + encoded.substring(0, 8) + "\\n"
				+ encoded.substring(8) + "\"}");
		final Path destination = Files.createDirectory(tempDir.resolve("linebreaks"));
		assertEquals(CommandResult.SUCCESS, downloadCrl("CN=Example CA", destination));
		assertArrayEquals(CRL_BYTES, Files.readAllBytes(destination.resolve("CN=Example CA.crl")));
	}

	@Test
	public void crlThatIsNotBase64IsAFunctionalFailure() throws IOException {
		server.respondWith(200, "{\"response_format\":\"DER\",\"crl\":\"<html>not a CRL</html>\"}");
		final Path destination = Files.createDirectory(tempDir.resolve("garbage"));
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, downloadCrl("CN=Example CA", destination));
		try (Stream<Path> files = Files.list(destination)) {
			assertEquals(0, files.count());
		}
	}

	@Test
	public void partitionIndexThatIsNotANumberSendsNoRequest() throws IOException {
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, downloadCrl("CN=Example CA",
				Files.createDirectory(tempDir.resolve("badindex")), "--index", "three"));
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void responseWithoutACrlIsAFunctionalFailure() throws IOException {
		// What EJBCA answers for an unknown CA and for a CA without a CRL. Before the fix this was an exception.
		server.respondWith(200, "{\"crl\":null,\"response_format\":\"DER\"}");
		final Path destination = Files.createDirectory(tempDir.resolve("nocrl"));
		try (LogCapture log = new LogCapture(GetLatestCrlCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, downloadCrl("CN=Unknown CA", destination));
			assertTrue(log.getOutput().startsWith("EJBCA returned no CRL for 'CN=Unknown CA'."), log.getOutput());
		}
		try (Stream<Path> files = Files.list(destination)) {
			assertEquals(0, files.count());
		}
	}

	@Test
	public void failedRequestIsAFunctionalFailure() throws IOException {
		server.respondWith(500, "{\"error_code\":500,\"error_message\":\"General failure.\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE,
				downloadCrl("CN=Example CA", Files.createDirectory(tempDir.resolve("failed"))));
	}

	@Test
	public void missingDestinationDirectoryIsAnError() {
		assertEquals(CommandResult.CLI_FAILURE, downloadCrl("CN=Example CA", tempDir.resolve("does-not-exist")));
	}

	private static CommandResult downloadCrl(final String issuerDn, final Path destination,
			final String... extraArguments) {
		final List<String> arguments = new ArrayList<>(Arrays.asList("--authkeystore", server.getClientKeystore(),
				"--authkeystorepass", LocalRestServer.PASSWORD, "--hostname", server.getHostname(),
				"--trust-authkeystore-chain", "--issuerdn", issuerDn, "--destination", destination.toString()));
		arguments.addAll(Arrays.asList(extraArguments));
		return new GetLatestCrlCommand().execute(arguments.toArray(new String[0]));
	}
}
