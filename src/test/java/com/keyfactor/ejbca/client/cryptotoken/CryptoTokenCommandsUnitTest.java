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
package com.keyfactor.ejbca.client.cryptotoken;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.LogCapture;
import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;

/**
 * Tests the <code>cryptotoken</code> commands against a local HTTPS server.
 */
public class CryptoTokenCommandsUnitTest extends CertificateCommandUnitTestBase {

	private static final String PATH = "/ejbca/ejbca-rest-api/v1/cryptotoken/";
	private static final String TOKEN = "Signing Token+1";
	private static final String ENCODED_TOKEN = "Signing%20Token%2B1";
	private static final String UNKNOWN = "{\"error_code\":422,\"error_message\":\"Unknown crypto token\"}";

	/** Runs a command that must fail locally, and checks that no request was sent and the error was logged. */
	private static void assertRejectedLocally(final Class<?> loggerClass, final ErceRestCommandBase command,
			final String expectedError, final String... arguments) {
		final int requests = server.getRequestCount();
		try (LogCapture log = new LogCapture(loggerClass)) {
			assertEquals(CommandResult.CLI_FAILURE, run(command, arguments));
			assertTrue(log.getOutput().contains(expectedError), log.getOutput());
		}
		assertEquals(requests, server.getRequestCount());
	}

	// activate

	@Test
	public void activatePutsTheActivationCode() {
		server.respondWith(200, "");
		try (LogCapture log = new LogCapture(ActivateCryptoTokenCommand.class)) {
			assertEquals(CommandResult.SUCCESS,
					run(new ActivateCryptoTokenCommand(), "--name", TOKEN, "--activationcode", "foo123"));
			assertTrue(log.getOutput().contains("Crypto token '" + TOKEN + "' activated."), log.getOutput());
		}
		assertEquals("PUT", server.getLastMethod());
		assertEquals(PATH + ENCODED_TOKEN + "/activate", server.getLastRawPath());
		assertTrue(server.getLastContentType().startsWith("application/json"), server.getLastContentType());
		final JsonObject body = lastRequest();
		assertEquals(Set.of("activation_code"), body.keySet());
		assertEquals("foo123", body.get("activation_code").getAsString());
	}

	@Test
	public void activateReadsTheActivationCodeFromAFile() throws Exception {
		server.respondWith(200, "");
		final String file = writeFile("pin.txt", "file-pin\n");
		assertEquals(CommandResult.SUCCESS,
				run(new ActivateCryptoTokenCommand(), "--name", TOKEN, "--activationcode", "file:" + file));
		assertEquals("file-pin", lastRequest().get("activation_code").getAsString());
	}

	@Test
	public void activateWithoutActivationCodeIsRejectedLocally() {
		assertRejectedLocally(ActivateCryptoTokenCommand.class, new ActivateCryptoTokenCommand(),
				"You must specify either --activationcode or -p", "--name", TOKEN);
	}

	@Test
	public void activateWithBlankNameIsRejectedLocally() {
		assertRejectedLocally(ActivateCryptoTokenCommand.class, new ActivateCryptoTokenCommand(),
				"--name can not be blank", "--name", " ", "--activationcode", "foo123");
	}

	@Test
	public void activateWithWrongCodeFailsWithEjbcasMessage() {
		server.respondWith(422, "{\"error_code\":422,\"error_message\":\"Invalid activation code\"}");
		try (LogCapture log = new LogCapture(ActivateCryptoTokenCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new ActivateCryptoTokenCommand(), "--name", TOKEN, "--activationcode", "wrong"));
			assertTrue(log.getOutput().contains("Invalid activation code"), log.getOutput());
		}
	}

	// deactivate

	@Test
	public void deactivatePutsWithoutABodyAndPrintsEjbcasMessage() {
		server.respondWith(200, "{\"message\":\"The crypto token was deactivated successfully.\"}");
		try (LogCapture log = new LogCapture(DeactivateCryptoTokenCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new DeactivateCryptoTokenCommand(), "--name", TOKEN));
			assertTrue(log.getOutput().contains("The crypto token was deactivated successfully."), log.getOutput());
		}
		assertEquals("PUT", server.getLastMethod());
		assertEquals(PATH + ENCODED_TOKEN + "/deactivate", server.getLastRawPath());
		assertEquals("", server.getLastBody());
	}

	@Test
	public void deactivateOfAutoActivatedTokenSucceedsAndSaysSo() {
		final String message = "The crypto token was reactivated due to automatic reactivation being enabled.";
		server.respondWith(200, "{\"message\":\"" + message + "\"}");
		try (LogCapture log = new LogCapture(DeactivateCryptoTokenCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new DeactivateCryptoTokenCommand(), "--name", TOKEN));
			assertTrue(log.getOutput().contains(message), log.getOutput());
		}
	}

	@Test
	public void deactivateOfUnknownTokenFails() {
		server.respondWith(422, UNKNOWN);
		try (LogCapture log = new LogCapture(DeactivateCryptoTokenCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new DeactivateCryptoTokenCommand(), "--name", "Nope"));
			assertTrue(log.getOutput().contains("Unknown crypto token"), log.getOutput());
		}
	}

	// generatekeys

	@Test
	public void generateKeysSendsEveryMember() {
		server.respondWith(201, "");
		try (LogCapture log = new LogCapture(GenerateKeysCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new GenerateKeysCommand(), "--name", TOKEN, "--alias", "signKey",
					"--keyalg", "RSA", "--keyspec", "4096", "--keyusage", "sign_encrypt"));
			assertTrue(log.getOutput().contains("Key pair 'signKey' generated in crypto token '" + TOKEN + "'."),
					log.getOutput());
		}
		assertEquals("POST", server.getLastMethod());
		assertEquals(PATH + ENCODED_TOKEN + "/generatekeys", server.getLastRawPath());
		final JsonObject body = lastRequest();
		assertEquals(Set.of("key_pair_alias", "key_alg", "key_spec", "key_usage"), body.keySet());
		assertEquals("signKey", body.get("key_pair_alias").getAsString());
		assertEquals("RSA", body.get("key_alg").getAsString());
		assertEquals("4096", body.get("key_spec").getAsString());
		assertEquals("SIGN_ENCRYPT", body.get("key_usage").getAsString());
	}

	@Test
	public void generateKeysSendsOnlyTheMandatoryMembers() {
		server.respondWith(201, "");
		assertEquals(CommandResult.SUCCESS,
				run(new GenerateKeysCommand(), "--name", TOKEN, "--alias", "ecKey", "--keyspec", "secp256r1"));
		final JsonObject body = lastRequest();
		assertEquals(Set.of("key_pair_alias", "key_spec"), body.keySet());
		assertFalse(body.has("key_alg"));
	}

	@Test
	public void generateKeysWithoutKeySpecIsRejectedLocally() {
		assertRejectedLocally(GenerateKeysCommand.class, new GenerateKeysCommand(), "--keyspec can not be blank",
				"--name", TOKEN, "--alias", "signKey", "--keyspec", " ");
	}

	@Test
	public void generateKeysWithUnknownKeyUsageIsRejectedLocally() {
		assertRejectedLocally(GenerateKeysCommand.class, new GenerateKeysCommand(), "--keyusage must be one of",
				"--name", TOKEN, "--alias", "signKey", "--keyspec", "4096", "--keyusage", "WRAP");
	}

	@Test
	public void generateKeysWithAliasInUseFailsWithEjbcasMessage() {
		server.respondWith(422, "{\"error_code\":422,\"error_message\":\"Key generation failed. Alias is in use\"}");
		try (LogCapture log = new LogCapture(GenerateKeysCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new GenerateKeysCommand(), "--name", TOKEN, "--alias", "signKey", "--keyspec", "4096"));
			assertTrue(log.getOutput().contains("Alias is in use"), log.getOutput());
		}
	}

	// removekeys

	@Test
	public void removeKeysPostsToThePathWithBothSegmentsEncoded() {
		server.respondWith(200, "");
		try (LogCapture log = new LogCapture(RemoveKeysCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new RemoveKeysCommand(), "--name", TOKEN, "--alias", "old key/1"));
			assertTrue(log.getOutput().contains("Key pair 'old key/1' removed"), log.getOutput());
		}
		assertEquals("POST", server.getLastMethod());
		assertEquals(PATH + ENCODED_TOKEN + "/old%20key%2F1/removekeys", server.getLastRawPath());
		assertEquals("", server.getLastBody());
	}

	@Test
	public void removeKeysOfUnknownAliasGivesAHint() {
		server.respondWith(422, "{\"error_code\":422,\"error_message\":\"Key generation for CryptoToken failed. Alias "
				+ "is in use, key length is invalid or testing the key pair fails.\"}");
		try (LogCapture log = new LogCapture(RemoveKeysCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new RemoveKeysCommand(), "--name", TOKEN, "--alias", "missing"));
			assertTrue(log.getOutput().contains("has a key pair with the alias 'missing'"), log.getOutput());
		}
	}

	@Test
	public void removeKeysWithBlankAliasIsRejectedLocally() {
		assertRejectedLocally(RemoveKeysCommand.class, new RemoveKeysCommand(), "--alias can not be blank", "--name",
				TOKEN, "--alias", "");
	}
}
