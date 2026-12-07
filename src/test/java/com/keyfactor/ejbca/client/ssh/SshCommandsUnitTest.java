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
package com.keyfactor.ejbca.client.ssh;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.LogCapture;
import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;

/**
 * Tests the <code>ssh</code> commands against a local HTTPS server.
 */
public class SshCommandsUnitTest extends CertificateCommandUnitTestBase {

	private static final String PATH = "/ejbca/ejbca-rest-api/v1/ssh/";
	private static final String CA = "SSH CA+1";
	private static final String ENCODED_CA = "SSH%20CA%2B1";
	private static final String CA_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleCaKey " + CA;
	private static final String USER_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleUserKey user@example.com";
	private static final String CERTIFICATE = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQExample "
			+ "user@example.com";

	/** Runs a command that must fail locally, and checks that no request was sent and the error was logged. */
	private static void assertRejectedLocally(final ErceRestCommandBase command, final String expectedError,
			final String... arguments) {
		final int requests = server.getRequestCount();
		try (LogCapture log = new LogCapture(command.getClass())) {
			assertEquals(CommandResult.CLI_FAILURE, run(command, arguments));
			assertTrue(log.getOutput().contains(expectedError), log.getOutput());
		}
		assertEquals(requests, server.getRequestCount());
	}

	private static String pubkeyResponse() {
		final JsonObject response = new JsonObject();
		response.addProperty("ca_name", CA);
		response.addProperty("response", CA_KEY);
		return response.toString();
	}

	private static String enrollResponse(final String certificateLine) {
		final JsonObject response = new JsonObject();
		response.addProperty("certificate",
				Base64.getEncoder().encodeToString(certificateLine.getBytes(StandardCharsets.UTF_8)));
		response.addProperty("response_format", "BYTE");
		return response.toString();
	}

	// pubkey

	@Test
	public void pubkeyGetsTheEncodedPathAndPrintsTheKey() {
		server.respondWith(200, pubkeyResponse());
		try (LogCapture log = new LogCapture(SshPublicKeyCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new SshPublicKeyCommand(), "--ca", CA));
			assertTrue(log.getOutput().contains(CA_KEY), log.getOutput());
		}
		assertEquals("GET", server.getLastMethod());
		assertEquals(PATH + ENCODED_CA + "/pubkey", server.getLastRawPath());
	}

	@Test
	public void pubkeyWritesTheKeyToOut() throws Exception {
		server.respondWith(200, pubkeyResponse());
		final Path out = newDirectory().resolve("ca.pub");
		assertEquals(CommandResult.SUCCESS, run(new SshPublicKeyCommand(), "--ca", CA, "--out", out.toString()));
		assertEquals(CA_KEY + "\n", Files.readString(out, StandardCharsets.UTF_8));
	}

	@Test
	public void pubkeyWithJsonPrintsTheResponse() {
		server.respondWith(200, pubkeyResponse());
		try (LogCapture log = new LogCapture(SshPublicKeyCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new SshPublicKeyCommand(), "--ca", CA, "--json"));
			assertTrue(log.getOutput().contains("\"ca_name\""), log.getOutput());
		}
	}

	@Test
	public void pubkeyOfUnknownCaFails() {
		server.respondWith(404, "{\"error_code\":404,\"error_message\":\"CA with name Nope does not exist.\"}");
		try (LogCapture log = new LogCapture(SshPublicKeyCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new SshPublicKeyCommand(), "--ca", "Nope"));
			assertTrue(log.getOutput().contains("CA with name Nope does not exist."), log.getOutput());
			assertFalse(log.getOutput().contains("is an SSH CA"), log.getOutput());
		}
	}

	@Test
	public void pubkeyServerErrorHintsAtTheCaType() {
		server.respondWith(500, "{\"error_code\":500,\"error_message\":\"General failure.\"}");
		try (LogCapture log = new LogCapture(SshPublicKeyCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new SshPublicKeyCommand(), "--ca", CA));
			assertTrue(log.getOutput().contains("Check that '" + CA + "' is an SSH CA."), log.getOutput());
		}
	}

	@Test
	public void pubkeyWithOutAndJsonIsRejectedLocally() throws Exception {
		assertRejectedLocally(new SshPublicKeyCommand(), "--out can not be combined with --json", "--ca", CA, "--json",
				"--out", newDirectory().resolve("ca.pub").toString());
	}

	@Test
	public void pubkeyWithDirectoryAsOutIsRejectedLocally() throws Exception {
		assertRejectedLocally(new SshPublicKeyCommand(), "is a directory", "--ca", CA, "--out",
				newDirectory().toString());
	}

	// enroll

	private static List<String> mandatoryEnrollArguments(final String pubkeyFile) {
		return List.of("--pubkey", pubkeyFile, "--keyid", "alice-laptop", "--username", "alice", "--password", "foo123",
				"--endentityprofile", "SSH EE");
	}

	private static CommandResult runEnroll(final List<String> first, final String... more) {
		final String[] arguments = new String[first.size() + more.length];
		for (int i = 0; i < first.size(); i++) {
			arguments[i] = first.get(i);
		}
		System.arraycopy(more, 0, arguments, first.size(), more.length);
		return run(new SshEnrollCommand(), arguments);
	}

	@Test
	public void enrollSendsEveryMember() throws Exception {
		server.respondWith(201, enrollResponse(CERTIFICATE));
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY + "\n");
		assertEquals(CommandResult.SUCCESS, runEnroll(mandatoryEnrollArguments(pubkey), "--certificateprofile",
				"SSH Users", "--ca", CA, "--principals", "alice, root ,,", "--comment", "Alice's laptop",
				"--forcecommand", "/usr/bin/uptime", "--sourceaddress", "192.0.2.0/24,198.51.100.7/32", "--notbefore",
				"2026-06-15T14:07:09Z", "--notafter", "2026-06-16T14:07:09+02:00"));
		assertEquals("POST", server.getLastMethod());
		assertEquals(PATH + "certificaterequest", server.getLastRawPath());
		assertTrue(server.getLastContentType().startsWith("application/json"), server.getLastContentType());
		final JsonObject body = lastRequest();
		assertEquals(Set.of("end_entity_profile", "certificate_profile", "certificate_authority", "key_id", "comment",
				"public_key", "principals", "critical_options", "username", "password", "not_before", "not_after"),
				body.keySet());
		assertEquals("SSH EE", body.get("end_entity_profile").getAsString());
		assertEquals("SSH Users", body.get("certificate_profile").getAsString());
		assertEquals(CA, body.get("certificate_authority").getAsString());
		assertEquals("alice-laptop", body.get("key_id").getAsString());
		assertEquals("Alice's laptop", body.get("comment").getAsString());
		assertEquals(USER_KEY, body.get("public_key").getAsString());
		final JsonArray principals = new JsonArray();
		principals.add("alice");
		principals.add("root");
		assertEquals(principals, body.get("principals"));
		final JsonObject criticalOptions = body.getAsJsonObject("critical_options");
		assertEquals(Set.of("force_command", "source_address"), criticalOptions.keySet());
		assertEquals("/usr/bin/uptime", criticalOptions.get("force_command").getAsString());
		assertEquals("192.0.2.0/24,198.51.100.7/32", criticalOptions.get("source_address").getAsString());
		assertEquals("alice", body.get("username").getAsString());
		assertEquals("foo123", body.get("password").getAsString());
		assertEquals("2026-06-15T14:07:09Z", body.get("not_before").getAsString());
		assertEquals("2026-06-16T14:07:09+02:00", body.get("not_after").getAsString());
	}

	@Test
	public void enrollWithOnlyMandatoryOptionsSendsOnlyThose() throws Exception {
		server.respondWith(201, enrollResponse(CERTIFICATE));
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		assertEquals(CommandResult.SUCCESS, runEnroll(mandatoryEnrollArguments(pubkey)));
		final JsonObject body = lastRequest();
		assertEquals(Set.of("end_entity_profile", "key_id", "public_key", "principals", "username", "password"),
				body.keySet());
		// EJBCA gives a NullPointerException without principals, so an empty list is sent
		assertEquals(new JsonArray(), body.get("principals"));
	}

	@Test
	public void enrollWithOneCriticalOptionSendsOnlyThatOne() throws Exception {
		server.respondWith(201, enrollResponse(CERTIFICATE));
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		assertEquals(CommandResult.SUCCESS,
				runEnroll(mandatoryEnrollArguments(pubkey), "--sourceaddress", "192.0.2.1/32"));
		assertEquals(Set.of("source_address"), lastRequest().getAsJsonObject("critical_options").keySet());
	}

	@Test
	public void enrollReadsThePasswordFromAFile() throws Exception {
		server.respondWith(201, enrollResponse(CERTIFICATE));
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		final String passwordFile = writeFile("password.txt", "file-password\n");
		assertEquals(CommandResult.SUCCESS, run(new SshEnrollCommand(), "--pubkey", pubkey, "--keyid", "k",
				"--username", "alice", "--password", "file:" + passwordFile, "--endentityprofile", "SSH EE"));
		assertEquals("file-password", lastRequest().get("password").getAsString());
	}

	@Test
	public void enrollPrintsTheDecodedCertificate() throws Exception {
		server.respondWith(201, enrollResponse(CERTIFICATE));
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		try (LogCapture log = new LogCapture(SshEnrollCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runEnroll(mandatoryEnrollArguments(pubkey)));
			assertTrue(log.getOutput().contains(CERTIFICATE), log.getOutput());
		}
	}

	@Test
	public void enrollWritesTheCertificateLineToOut() throws Exception {
		server.respondWith(201, enrollResponse(CERTIFICATE + "\n"));
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		final Path out = newDirectory().resolve("id_ed25519-cert.pub");
		assertEquals(CommandResult.SUCCESS, runEnroll(mandatoryEnrollArguments(pubkey), "--out", out.toString()));
		assertEquals(CERTIFICATE + "\n", Files.readString(out, StandardCharsets.UTF_8));
	}

	@Test
	public void enrollWithJsonPrintsTheResponse() throws Exception {
		server.respondWith(201, enrollResponse(CERTIFICATE));
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		try (LogCapture log = new LogCapture(SshEnrollCommand.class)) {
			assertEquals(CommandResult.SUCCESS, runEnroll(mandatoryEnrollArguments(pubkey), "--json"));
			assertTrue(log.getOutput().contains("\"response_format\":\"BYTE\""), log.getOutput());
		}
	}

	@Test
	public void enrollWithoutPasswordIsRejectedLocally() throws Exception {
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		assertRejectedLocally(new SshEnrollCommand(), "You must specify either --password or -p", "--pubkey", pubkey,
				"--keyid", "k", "--username", "alice", "--endentityprofile", "SSH EE");
	}

	@Test
	public void enrollWithBlankMandatoryOptionsIsRejectedLocally() throws Exception {
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		for (final String argument : new String[] { "--keyid", "--username", "--endentityprofile" }) {
			final List<String> arguments = new ArrayList<>(mandatoryEnrollArguments(pubkey));
			arguments.set(arguments.indexOf(argument) + 1, " ");
			assertRejectedLocally(new SshEnrollCommand(), argument + " can not be blank",
					arguments.toArray(new String[0]));
		}
	}

	@Test
	public void enrollWithEmptyPublicKeyFileIsRejectedLocally() throws Exception {
		final String pubkey = writeFile("empty.pub", "\n");
		assertRejectedLocally(new SshEnrollCommand(), "is empty",
				mandatoryEnrollArguments(pubkey).toArray(new String[0]));
	}

	@Test
	public void enrollWithMissingPublicKeyFileIsRejectedLocally() throws Exception {
		final String pubkey = newDirectory().resolve("missing.pub").toString();
		assertRejectedLocally(new SshEnrollCommand(), "was not found",
				mandatoryEnrollArguments(pubkey).toArray(new String[0]));
	}

	@Test
	public void enrollWithRfc4716PublicKeyIsRejectedLocally() throws Exception {
		final String pubkey = writeFile("id_ed25519.rfc4716", "---- BEGIN SSH2 PUBLIC KEY ----\n"
				+ "Comment: \"256-bit ED25519\"\nAAAAC3NzaC1lZDI1NTE5AAAAIExampleUserKey\n---- END SSH2 PUBLIC KEY ----\n");
		assertRejectedLocally(new SshEnrollCommand(), "ssh-keygen -i -f " + pubkey,
				mandatoryEnrollArguments(pubkey).toArray(new String[0]));
	}

	@Test
	public void enrollServerErrorHintsAtThePublicKey() throws Exception {
		server.respondWith(500, "{\"error_code\":500,\"error_message\":\"General failure.\"}");
		final String pubkey = writeFile("id_ed25519.pub", "ssh-ed25519 AAAAnotakey");
		try (LogCapture log = new LogCapture(SshEnrollCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runEnroll(mandatoryEnrollArguments(pubkey)));
			assertTrue(log.getOutput().contains("holds a valid OpenSSH public key"), log.getOutput());
		}
	}

	@Test
	public void enrollWithReadOnlyOutFileIsRejectedLocally() throws Exception {
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		final Path out = newDirectory().resolve("id_ed25519-cert.pub");
		Files.writeString(out, "old");
		assertTrue(out.toFile().setWritable(false));
		try {
			final List<String> arguments = new ArrayList<>(mandatoryEnrollArguments(pubkey));
			arguments.addAll(List.of("--out", out.toString()));
			assertRejectedLocally(new SshEnrollCommand(), "exists and can not be written to",
					arguments.toArray(new String[0]));
		} finally {
			out.toFile().setWritable(true);
		}
	}

	@Test
	public void enrollWithOutSameAsPubkeyIsRejectedLocally() throws Exception {
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		final Path sameFile = Path.of(pubkey).getParent().resolve(".").resolve("id_ed25519.pub");
		final List<String> arguments = new ArrayList<>(mandatoryEnrollArguments(pubkey));
		arguments.addAll(List.of("--out", sameFile.toString()));
		assertRejectedLocally(new SshEnrollCommand(), "--out is the same file as --pubkey",
				arguments.toArray(new String[0]));
		assertEquals(USER_KEY, Files.readString(Path.of(pubkey), StandardCharsets.UTF_8));
	}

	@Test
	public void enrollWithInvalidPubkeyPathIsRejectedLocally() {
		assertRejectedLocally(new SshEnrollCommand(), "is not a valid path",
				mandatoryEnrollArguments("bad\u0000.pub").toArray(new String[0]));
	}

	@Test
	public void enrollWaitingForApprovalFailsWithTheRequestId() throws Exception {
		server.respondWith(202, "{\"info_message\":\"Waiting for approval\",\"request_id\":1234}");
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		try (LogCapture log = new LogCapture(SshEnrollCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runEnroll(mandatoryEnrollArguments(pubkey)));
			assertTrue(log.getOutput().contains("Approval request ID: 1234."), log.getOutput());
			assertTrue(log.getOutput().contains("approval status --requestid 1234"), log.getOutput());
		}
	}

	@Test
	public void enrollWithEmptyPrincipalsIsRejectedLocally() throws Exception {
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		final List<String> arguments = new ArrayList<>(mandatoryEnrollArguments(pubkey));
		arguments.addAll(List.of("--principals", " , "));
		assertRejectedLocally(new SshEnrollCommand(), "--principals must name at least one principal",
				arguments.toArray(new String[0]));
	}

	@Test
	public void enrollWithUnknownProfileFailsWithEjbcasMessage() throws Exception {
		server.respondWith(400, "{\"error_code\":400,\"error_message\":\"Could not find end entity profile with name "
				+ "SSH EE.\"}");
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		try (LogCapture log = new LogCapture(SshEnrollCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runEnroll(mandatoryEnrollArguments(pubkey)));
			assertTrue(log.getOutput().contains("Could not find end entity profile with name SSH EE."),
					log.getOutput());
		}
	}

	@Test
	public void enrollWithInvalidKeyFailsWithEjbcasMessage() throws Exception {
		server.respondWith(400, "{\"error_code\":400,\"error_message\":\"Invalid SSH public key\"}");
		final String pubkey = writeFile("id_ed25519.pub", "not a key");
		try (LogCapture log = new LogCapture(SshEnrollCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, runEnroll(mandatoryEnrollArguments(pubkey)));
			assertTrue(log.getOutput().contains("Invalid SSH public key"), log.getOutput());
		}
	}

	@Test
	public void enrollWithUnreadableCertificateFails() throws Exception {
		server.respondWith(201, "{\"certificate\":\"%%%\",\"response_format\":\"BYTE\"}");
		final String pubkey = writeFile("id_ed25519.pub", USER_KEY);
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, runEnroll(mandatoryEnrollArguments(pubkey)));
	}
}
