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

import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.keyfactor.ejbca.client.LogCapture;
import com.keyfactor.util.CertTools;

/**
 * Tests that the <code>ocspstress</code> command runs as many requests in parallel as it has threads, reuses
 * connections unless told not to, and reports latency of the successful requests.
 */
public class OcspStressTestUnitTest {

	@TempDir
	static Path tempDir;

	private static LocalOcspResponder responder;
	private static String caCertificateFile;
	private static String serialNumberFile;

	@BeforeAll
	public static void startResponder() throws Exception {
		// The command uses the BouncyCastle provider, which ErceClient installs when Erce runs
		if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
			Security.addProvider(new BouncyCastleProvider());
		}
		responder = new LocalOcspResponder();
		caCertificateFile = Files.writeString(tempDir.resolve("ca.pem"),
				CertTools.getPemFromCertificate(responder.getCaCertificate()), StandardCharsets.UTF_8).toString();
		serialNumberFile = Files.writeString(tempDir.resolve("serials.txt"), "1A2B\n3C4D\n", StandardCharsets.UTF_8)
				.toString();
	}

	@AfterAll
	public static void stopResponder() {
		if (responder != null) {
			responder.close();
		}
	}

	@BeforeEach
	public void reset() throws Exception {
		responder.signWithCaKey(false);
		responder.setResponseDelay(0);
		responder.resetStatistics();
	}

	private static CommandResult runOcspStress(final int threads, final int waitTime, final String... extra) {
		final List<String> arguments = new ArrayList<>(Arrays.asList("--ocspurl", responder.getUrl(), "--ocspsnfile",
				serialNumberFile, "--cacertfile", caCertificateFile, "--threads", String.valueOf(threads),
				"--waittime", String.valueOf(waitTime), "--duration", "1", "--progressinterval", "0"));
		arguments.addAll(Arrays.asList(extra));
		return new OcspStressTestCommand().execute(arguments.toArray(new String[0]));
	}

	@Test
	public void succeedsAndReportsLatencyAndStatus() {
		try (LogCapture capture = new LogCapture(OcspStressTestCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runOcspStress(2, 20, "--verifynonce"));
			final String output = capture.getOutput();
			assertTrue(output.contains("Failed requests: 0"), output);
			assertTrue(output.contains("Response Times of successful requests (ms):"), output);
			assertTrue(output.contains("  P99:  "), output);
			assertTrue(output.contains("  GOOD: " + responder.getRequestCount()), output);
		}
	}

	@Test
	public void reusesConnections() {
		assertEquals(CommandResult.SUCCESS, runOcspStress(2, 20));
		assertTrue(responder.getRequestCount() >= 10, "requests: " + responder.getRequestCount());
		assertTrue(responder.getConnectionCount() <= 2, "connections: " + responder.getConnectionCount());
	}

	@Test
	public void opensANewConnectionPerRequestWithNewConnection() {
		assertEquals(CommandResult.SUCCESS, runOcspStress(1, 20, "--newconnection"));
		assertTrue(responder.getRequestCount() >= 10, "requests: " + responder.getRequestCount());
		assertEquals(responder.getRequestCount(), responder.getConnectionCount());
	}

	@Test
	public void runsAsManyRequestsAtOnceAsThereAreThreads() {
		// More threads than the common fork-join pool would run at once
		final int threads = Math.max(4, Runtime.getRuntime().availableProcessors() + 2);
		responder.setResponseDelay(500);
		assertEquals(CommandResult.SUCCESS, runOcspStress(threads, 0));
		assertEquals(threads, responder.getMaxConcurrentRequests());
	}

	@Test
	public void csvResultsHaveMillisecondsWithDecimals() throws Exception {
		final Path csv = Files.createTempDirectory(tempDir, "out").resolve("results.csv");
		assertEquals(CommandResult.SUCCESS, runOcspStress(1, 20, "--outputformat", "csv", "--outputfile",
				csv.toString()));
		final List<String> lines = Files.readAllLines(csv, StandardCharsets.UTF_8);
		assertTrue(lines.get(0).startsWith("Test Duration (s),Total Requests,Successful,Failed,Throughput (req/s),"
				+ "Min Response (ms),"), lines.get(0));
		final String[] values = lines.get(1).split(",");
		assertEquals(lines.get(0).split(",").length, values.length);
		assertTrue(values[5].matches("\\d+\\.\\d{3}"), values[5]);
	}

	@Test
	public void certIdIsHashedWithSha256ByDefault() {
		assertEquals(CommandResult.SUCCESS, runOcspStress(1, 100));
		assertEquals(NISTObjectIdentifiers.id_sha256.getId(), responder.getLastCertIdHashAlgorithm());
	}

	@Test
	public void certIdHashCanBeChosen() {
		assertEquals(CommandResult.SUCCESS, runOcspStress(1, 100, "--certidhash", "sha3-512"));
		assertEquals(NISTObjectIdentifiers.id_sha3_512.getId(), responder.getLastCertIdHashAlgorithm());
		assertEquals(CommandResult.SUCCESS, runOcspStress(1, 100, "--certidhash", "SHA1"));
		assertEquals(OIWObjectIdentifiers.idSHA1.getId(), responder.getLastCertIdHashAlgorithm());
	}

	@Test
	public void unknownCertIdHashIsRejected() {
		assertEquals(CommandResult.CLI_FAILURE, runOcspStress(1, 100, "--certidhash", "MD5"));
		assertEquals(0, responder.getRequestCount());
	}

	@Test
	public void unknownRequestTypeIsRejected() {
		assertEquals(CommandResult.CLI_FAILURE, runOcspStress(1, 100, "--reqtype", "PUT"));
		assertEquals(0, responder.getRequestCount());
	}

	@Test
	public void signsRequestsWithTheAlgorithmOfAnEcKey() throws Exception {
		final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		final KeyPair keys = generator.generateKeyPair();
		final X500Name name = new X500Name("CN=Erce Test OCSP Requestor,O=Example,C=SE");
		final long now = System.currentTimeMillis();
		final X509Certificate certificate = new JcaX509CertificateConverter().getCertificate(
				new JcaX509v3CertificateBuilder(name, BigInteger.ONE, new Date(now - 60_000L),
						new Date(now + 24L * 60 * 60 * 1000), name, keys.getPublic())
						.build(new JcaContentSignerBuilder("SHA256withECDSA").build(keys.getPrivate())));
		final KeyStore keyStore = KeyStore.getInstance("PKCS12");
		keyStore.load(null, null);
		keyStore.setKeyEntry("requestor", keys.getPrivate(), "foo123".toCharArray(),
				new X509Certificate[] { certificate });
		final Path keyStoreFile = Files.createTempDirectory(tempDir, "signer").resolve("requestor.p12");
		try (OutputStream out = Files.newOutputStream(keyStoreFile)) {
			keyStore.store(out, "foo123".toCharArray());
		}
		assertEquals(CommandResult.SUCCESS, runOcspStress(1, 100, "--ocspauthstore", keyStoreFile.toString(),
				"--ocspauthpasswd", "foo123"));
		assertEquals(X9ObjectIdentifiers.ecdsa_with_SHA256.getId(), responder.getLastRequestSignatureAlgorithm());
	}

	@Test
	public void acceptsTheCaCertificateInTheResponse() throws Exception {
		responder.signWithCaKey(true);
		assertEquals(CommandResult.SUCCESS, runOcspStress(1, 100));
	}

	@Test
	public void acceptsAResponderCertificateThatTheCaIssuedForOcspSigning() throws Exception {
		responder.signWithResponderCertificate(true, true);
		try (LogCapture capture = new LogCapture(OcspStressTestCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runOcspStress(1, 100));
			assertTrue(capture.getOutput().contains("Failed requests: 0"), capture.getOutput());
		}
	}

	@Test
	public void rejectsAResponderCertificateWithoutOcspSigning() throws Exception {
		responder.signWithResponderCertificate(true, false);
		assertRejectsTheResponderCertificate();
	}

	@Test
	public void rejectsAResponderCertificateThatTheCaDidNotIssue() throws Exception {
		responder.signWithResponderCertificate(false, true);
		assertRejectsTheResponderCertificate();
	}

	private static void assertRejectsTheResponderCertificate() {
		try (LogCapture capture = new LogCapture(OcspStressTestCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runOcspStress(1, 100));
			final String output = capture.getOutput();
			assertTrue(output.contains("  Untrusted responder certificate: "), output);
			assertTrue(output.contains("was not issued by CN=Erce Test OCSP CA,O=Example,C=SE for OCSP signing"), output);
		}
	}

	@Test
	public void noVerifyAcceptsAResponderCertificateThatTheCaDidNotIssue() throws Exception {
		responder.signWithResponderCertificate(false, true);
		assertEquals(CommandResult.SUCCESS, runOcspStress(1, 100, "--noverify"));
	}

	@Test
	public void requestsWithoutNonceArePreparedAndAnswered() {
		try (LogCapture capture = new LogCapture(OcspStressTestCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runOcspStress(2, 20, "--ocspnoncelen", "0"));
			final String output = capture.getOutput();
			assertTrue(output.contains("each is built once per serial number"), output);
			assertTrue(output.contains("Failed requests: 0"), output);
		}
	}

	@Test
	public void savedRequestsAreTheRequestsSent() throws Exception {
		final Path debug = Files.createTempDirectory(tempDir, "debug");
		assertEquals(CommandResult.SUCCESS, runOcspStress(1, 200, "--saveocsp", debug.toString()));
		final Path saved = debug.resolve("ocsp-req-t0-r0.der");
		final OCSPReq request = new OCSPReq(Files.readAllBytes(saved));
		assertEquals(1, request.getRequestList().length);
		assertTrue(Files.exists(debug.resolve("ocsp-resp-t0-r0.der")));
	}

	@Test
	public void requestsDuringTheWarmupAreNotCounted() {
		try (LogCapture capture = new LogCapture(OcspStressTestCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runOcspStress(1, 50, "--warmup", "1"));
			final String output = capture.getOutput();
			final long warmup = output.lines().filter(l -> l.contains("Requests completed during the warm-up, not counted: "))
					.map(l -> Long.parseLong(l.substring(l.lastIndexOf(' ') + 1))).findFirst().orElse(-1L);
			final long counted = output.lines().filter(l -> l.contains("Total requests: "))
					.map(l -> Long.parseLong(l.substring(l.lastIndexOf(' ') + 1))).findFirst().orElse(-1L);
			assertTrue(warmup > 5 && counted > 5, output);
			// Each request is either a warm-up request or a counted one
			assertEquals(responder.getRequestCount(), warmup + counted, output);
			assertTrue(output.contains("after a warm-up of 1 second"), output);
		}
	}

	@Test
	public void rejectsANegativeWarmup() {
		assertEquals(CommandResult.CLI_FAILURE, runOcspStress(1, 100, "--warmup", "-5"));
		assertEquals(0, responder.getRequestCount());
	}
}
