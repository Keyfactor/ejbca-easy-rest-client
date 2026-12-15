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
package com.keyfactor.ejbca.client.stress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.LocalRestServer;
import com.keyfactor.ejbca.client.LogCapture;
import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;

/**
 * Tests that the <code>stress</code> command runs as many requests in parallel as it has threads, reuses connections
 * unless told not to, measures latency and summarizes failures.
 */
public class X509StressTestUnitTest extends CertificateCommandUnitTestBase {

	private static String issuedCertificate;

	/** The command uses the BouncyCastle provider, which ErceClient installs when Erce runs. */
	@BeforeAll
	public static void installBouncyCastle() {
		if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
			Security.addProvider(new BouncyCastleProvider());
		}
	}

	@BeforeEach
	public void respondWithCertificate() throws Exception {
		if (issuedCertificate == null) {
			issuedCertificate = "{\"certificate\":\"" + toBase64(createCertificate("CN=stress.example.com",
					BigInteger.TEN)) + "\"}";
		}
		server.respondWith(201, issuedCertificate);
		server.resetConnectionStatistics();
	}

	@AfterEach
	public void removeDelay() {
		server.setResponseDelay(0);
	}

	private static CommandResult runStress(final int threads, final int certs, final String... extra) {
		final List<String> arguments = new ArrayList<>(Arrays.asList("--ca", "ServerCA", "--endentityprofile", "Server",
				"--certificateprofile", "Server", "--threads", String.valueOf(threads), "--certs",
				String.valueOf(certs), "--progressinterval", "0"));
		arguments.addAll(Arrays.asList(extra));
		return run(new X509StressTestCommand(), arguments.toArray(new String[0]));
	}

	@Test
	public void runsAsManyRequestsAtOnceAsThereAreThreads() {
		// More threads than the common fork-join pool would run at once
		final int threads = Math.max(4, Runtime.getRuntime().availableProcessors() + 2);
		server.setResponseDelay(1000);
		assertEquals(CommandResult.SUCCESS, runStress(threads, 1));
		assertEquals(threads, server.getMaxConcurrentRequests());
	}

	@Test
	public void reusesTheConnection() {
		assertEquals(CommandResult.SUCCESS, runStress(1, 5));
		assertEquals(1, server.getConnectionCount());
	}

	@Test
	public void opensANewConnectionPerRequestWithNewConnection() {
		assertEquals(CommandResult.SUCCESS, runStress(1, 5, "--newconnection"));
		assertEquals(5, server.getConnectionCount());
	}

	@Test
	public void revocationReusesTheConnectionOfTheIssuance() {
		assertEquals(CommandResult.SUCCESS, runStress(1, 3, "--revoke"));
		assertEquals(1, server.getConnectionCount());
	}

	@Test
	public void reportsLatencyPercentiles() {
		try (LogCapture capture = new LogCapture(X509StressTestCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runStress(1, 2, "--revoke"));
			final String output = capture.getOutput();
			assertTrue(output.contains("2 certificates were successfully issued, with 0 issuance failures."), output);
			assertTrue(output.contains("Issuance latency of successful requests (ms):"), output);
			assertTrue(output.contains("Revocation latency of successful requests (ms):"), output);
			assertTrue(output.contains("  P99:  "), output);
		}
	}

	/**
	 * Runs one issuance against the local server reached as localhost, a name that is not in its TLS certificate (it
	 * has only 127.0.0.1), as when connecting through a tunnel.
	 */
	private static CommandResult runStressAsLocalhost(final String tlsOption) {
		final String port = server.getHostname().substring(server.getHostname().lastIndexOf(':') + 1);
		return new X509StressTestCommand().execute("--authkeystore", server.getClientKeystore(), "--authkeystorepass",
				LocalRestServer.PASSWORD, "--hostname", "localhost:" + port, tlsOption, "--ca", "ServerCA",
				"--endentityprofile", "Server", "--certificateprofile", "Server", "--threads", "1", "--certs", "1",
				"--progressinterval", "0");
	}

	@Test
	public void hostnameMismatchIsRejected() {
		final int requestsBefore = server.getRequestCount();
		try (LogCapture capture = new LogCapture(X509StressTestCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runStressAsLocalhost("--trust-authkeystore-chain"));
			final String output = capture.getOutput();
			assertTrue(output.contains("Request error: SSLPeerUnverifiedException: 1"), output);
		}
		assertEquals(requestsBefore, server.getRequestCount());
	}

	@Test
	public void hostnameMismatchIsAcceptedWithInsecure() {
		try (LogCapture capture = new LogCapture(X509StressTestCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runStressAsLocalhost("--insecure"));
			final String output = capture.getOutput();
			assertTrue(output.contains("1 certificates were successfully issued, with 0 issuance failures."), output);
		}
	}

	@Test
	public void summarizesFailuresByCategory() {
		server.respondWith(500, "{\"error_code\":500,\"error_message\":\"General failure.\"}");
		try (LogCapture capture = new LogCapture(X509StressTestCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runStress(1, 3));
			final String output = capture.getOutput();
			assertTrue(output.contains("Issuance failures by kind: 3"), output);
			assertTrue(output.contains("  HTTP 500: 3"), output);
			// Logged once while running, and kept for the summary
			assertEquals(1, output.lines().filter(line -> line.contains("further failures like this")).count(), output);
			assertEquals(3, output.lines().filter(line -> line.startsWith("  Thread ID: 0, Iteration: ")).count(),
					output);
		}
	}

	@Test
	public void aRequestThatTakesTooLongTimesOut() {
		server.setResponseDelay(2500);
		try (LogCapture capture = new LogCapture(X509StressTestCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runStress(1, 1, "--timeout", "1"));
			assertTrue(capture.getOutput().contains("  Request error: SocketTimeoutException: 1"), capture.getOutput());
		}
	}

	@Test
	public void rejectsATimeoutThatIsNotPositive() {
		assertEquals(CommandResult.CLI_FAILURE, runStress(1, 1, "--timeout", "0"));
	}

	@Test
	public void csvResultsEndWithLatencyColumns() throws Exception {
		final Path csv = newDirectory().resolve("results.csv");
		assertEquals(CommandResult.SUCCESS, runStress(1, 2, "--outputformat", "csv", "--outputfile", csv.toString()));
		final List<String> lines = Files.readAllLines(csv, StandardCharsets.UTF_8);
		assertTrue(lines.get(0).startsWith("Test Duration (s),Total Certificates,Successful Issuances,Failed Issuances,"
				+ "Throughput (certs/s),Timestamp,Issuance Min (ms),Issuance Mean (ms),"), lines.get(0));
		assertEquals(lines.get(0).split(",").length, lines.get(1).split(",").length);
	}

	@Test
	public void latencyLeavesOutResponsesWithoutACertificate() throws Exception {
		server.respondWith(201, "not a certificate");
		final Path csv = newDirectory().resolve("results.csv");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE,
				runStress(1, 2, "--outputformat", "csv", "--outputfile", csv.toString()));
		final List<String> values = Arrays.asList(Files.readAllLines(csv, StandardCharsets.UTF_8).get(1).split(","));
		// The six issuance latency columns: nothing was issued, so nothing was measured
		assertEquals(List.of("0.000", "0.000", "0.000", "0.000", "0.000", "0.000"),
				values.subList(values.size() - 6, values.size()), values.toString());
	}

	@Test
	public void aResponseWithoutACertificateIsAFailureAndTheThreadGoesOn() {
		server.respondWith(201, "{\"certificate\":null}");
		final int requestsBefore = server.getRequestCount();
		try (LogCapture capture = new LogCapture(X509StressTestCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runStress(1, 3));
			assertTrue(capture.getOutput().contains("  Unparsable certificate: 3"), capture.getOutput());
		}
		assertEquals(3, server.getRequestCount() - requestsBefore);
	}

	@Test
	public void aCertificateThatIsNotBase64IsAFailure() {
		server.respondWith(201, "{\"certificate\":\"not*base64\"}");
		try (LogCapture capture = new LogCapture(X509StressTestCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runStress(1, 2));
			assertTrue(capture.getOutput().contains("  Unparsable certificate: 2"), capture.getOutput());
		}
	}

	@Test
	public void progressCountsOnlyAnsweredRequests() {
		server.setResponseDelay(2500);
		final PrintStream originalOut = System.out;
		final ByteArrayOutputStream printed = new ByteArrayOutputStream();
		try {
			System.setOut(new PrintStream(printed, true, StandardCharsets.UTF_8));
			final List<String> arguments = new ArrayList<>(Arrays.asList("--ca", "ServerCA", "--endentityprofile",
					"Server", "--certificateprofile", "Server", "--threads", "2", "--certs", "1",
					"--progressinterval", "1"));
			assertEquals(CommandResult.SUCCESS, run(new X509StressTestCommand(), arguments.toArray(new String[0])));
		} finally {
			System.setOut(originalOut);
		}
		final String output = printed.toString(StandardCharsets.UTF_8);
		// Both requests are still waiting for the server when the first progress line is printed
		final String firstProgress = output.lines().filter(line -> line.startsWith("Progress: ")).findFirst()
				.orElse("");
		assertTrue(firstProgress.startsWith("Progress: 0/2 certs (0 successful, 0 failed) - 0.00 certs/s"), output);
	}

	@Test
	public void csvNumbersDoNotDependOnTheLocale() throws Exception {
		final Locale original = Locale.getDefault();
		final Path csv = newDirectory().resolve("results.csv");
		try {
			// Swedish uses a decimal comma, which would split a value into two columns
			Locale.setDefault(Locale.forLanguageTag("sv-SE"));
			assertEquals(CommandResult.SUCCESS, runStress(1, 2, "--outputformat", "csv", "--outputfile", csv.toString()));
		} finally {
			Locale.setDefault(original);
		}
		final List<String> lines = Files.readAllLines(csv, StandardCharsets.UTF_8);
		assertEquals(lines.get(0).split(",").length, lines.get(1).split(",").length, lines.get(1));
		assertTrue(lines.get(1).matches("\\d+\\.\\d{2},.*"), lines.get(1));
	}

	@Test
	public void bulkRevocationReusesTheConnection() throws Exception {
		server.respondWith(200, "{\"revoked\":true}");
		try (LogCapture capture = new LogCapture(X509StressTestCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new X509StressTestCommand(), "--threads", "1",
					"--progressinterval", "0", "--revokefile",
					writeFile("certs.txt", "1A|" + ISSUER_DN + "\n2B|" + ISSUER_DN + "\n3C|" + ISSUER_DN + "\n")));
			assertTrue(capture.getOutput().contains("Revocation latency of successful requests (ms):"),
					capture.getOutput());
		}
		assertEquals(1, server.getConnectionCount());
	}

	@Test
	public void enrollmentSendsThePreparedJsonPayload() {
		assertEquals(CommandResult.SUCCESS, runStress(1, 1));
		assertEquals("POST", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/pkcs10enroll", server.getLastRawPath());
		assertTrue(server.getLastContentType().startsWith("application/json"), server.getLastContentType());
		final JsonObject payload = JsonUtil.parseObject(server.getLastBody());
		assertEquals("ServerCA", JsonUtil.getString(payload, "certificate_authority_name"));
		assertTrue(JsonUtil.getString(payload, "certificate_request").startsWith("-----BEGIN CERTIFICATE REQUEST-----"));
	}

	@Test
	public void revocationAfterIssuanceSendsTheRevocationRequest() {
		assertEquals(CommandResult.SUCCESS, runStress(1, 1, "--revoke"));
		assertEquals("PUT", server.getLastMethod());
		assertTrue(server.getLastRawPath().startsWith("/ejbca/ejbca-rest-api/v1/certificate/" + ENCODED_ISSUER_DN + "/"),
				server.getLastRawPath());
		assertTrue(server.getLastRawPath().endsWith("/revoke"), server.getLastRawPath());
		assertEquals("reason=UNSPECIFIED", server.getLastRawQuery());
		assertEquals("{}", server.getLastBody());
		assertTrue(server.getLastContentType().startsWith("application/json"), server.getLastContentType());
	}

	@Test
	public void bulkRevocationUsesTheIssuerOfEachCertificate() throws Exception {
		server.respondWith(200, "{\"revoked\":true}");
		assertEquals(CommandResult.SUCCESS, run(new X509StressTestCommand(), "--threads", "1", "--progressinterval", "0",
				"--revokefile", writeFile("two-issuers.txt", "1A|" + ISSUER_DN + "\n2B|CN=Other CA,O=Example,C=SE\n")));
		assertEquals("/ejbca/ejbca-rest-api/v1/certificate/CN%3DOther%20CA%2CO%3DExample%2CC%3DSE/2B/revoke",
				server.getLastRawPath());
		assertEquals("reason=UNSPECIFIED", server.getLastRawQuery());
		assertEquals("{}", server.getLastBody());
	}

	@Test
	public void requestsDuringTheWarmupAreNotCounted() throws Exception {
		// One request at a time, 700 ms each: only the first completes during the 1 s warm-up
		server.setResponseDelay(700);
		final Path csv = newDirectory().resolve("results.csv");
		try (LogCapture capture = new LogCapture(X509StressTestCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runStress(1, 4, "--warmup", "1", "--outputformat", "csv",
					"--outputfile", csv.toString()));
			final String output = capture.getOutput();
			assertTrue(output.contains("Issuances during the 1 second warm-up, not counted: 1"), output);
			assertTrue(output.contains("3 certificates were successfully issued, with 0 issuance failures."), output);
		}
		// The total in the results is that of the counted requests
		final String[] results = Files.readAllLines(csv, StandardCharsets.UTF_8).get(1).split(",");
		assertEquals("3", results[1]);
		assertEquals("3", results[2]);
	}

	@Test
	public void aTestThatEndsDuringTheWarmupMeasuresNothing() {
		try (LogCapture capture = new LogCapture(X509StressTestCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runStress(1, 1, "--warmup", "30"));
			assertTrue(capture.getOutput().contains("The test ended during the warm-up, so nothing was measured."),
					capture.getOutput());
		}
	}

	@Test
	public void rejectsANegativeWarmup() {
		assertEquals(CommandResult.CLI_FAILURE, runStress(1, 1, "--warmup", "-1"));
	}

	@Test
	public void preparationLogsEveryTenthOnce() {
		try (LogCapture capture = new LogCapture(X509StressTestCommand.class)) {
			// Fewer than 10 threads, which used to log "0 % done." only
			assertEquals(CommandResult.SUCCESS, runStress(2, 5));
			final String output = capture.getOutput();
			for (int percent = 10; percent <= 100; percent += 10) {
				final String line = percent + " % done.";
				assertEquals(1, output.lines().filter(l -> l.endsWith(line) && !l.endsWith("0" + line)).count(),
						line + " in " + output);
			}
		}
	}

	@Test
	public void keysSavedByParallelPreparationCanBeLoaded() throws Exception {
		final Path keys = newDirectory();
		assertEquals(CommandResult.SUCCESS, runStress(3, 2, "--savekeys", keys.toString()));
		try (var files = Files.list(keys)) {
			assertEquals(6, files.count());
		}
		assertEquals(CommandResult.SUCCESS, runStress(3, 2, "--loadkeys", keys.toString()));
	}

	@Test
	public void parallelPreparationKeepsEachPayloadInItsPlace() {
		// One worker thread sends its payloads in order, so the last request is that of the last end entity
		assertEquals(CommandResult.SUCCESS, runStress(1, 40, "--prefix", "order", "--history", "1"));
		final JsonObject payload = JsonUtil.parseObject(server.getLastBody());
		assertEquals("order_0_39", JsonUtil.getString(payload, "username"));
	}

	@Test
	public void aRevocationIsCountedWithItsIssuance() {
		// 700 ms per request: the first issuance completes in the 1 s warm-up and its revocation after it
		server.setResponseDelay(700);
		try (LogCapture capture = new LogCapture(X509StressTestCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runStress(1, 4, "--warmup", "1", "--revoke"));
			final String output = capture.getOutput();
			assertTrue(output.contains("Issuances, with their revocations, during the 1 second warm-up, not counted: 1"),
					output);
			assertTrue(output.contains("3 certificates were successfully issued, with 0 issuance failures."), output);
			assertTrue(output.contains("3 certificates were successfully revoked, with 0 revocation failures."), output);
		}
	}
}
