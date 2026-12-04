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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import com.google.gson.JsonObject;

/**
 * Tests the request helpers and opt-in shared options of {@link ErceRestCommandBase} against a local HTTPS server.
 */
public class ErceRestCommandBaseHelpersUnitTest {

	private static final String SECRET_ARG = "--secret";
	private static final String SECRET_PROMPT_ARG = "-sp";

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

	@ParameterizedTest
	@CsvSource(delimiter = '|', value = {
			"ManagementCA|ManagementCA",
			"Management CA|Management%20CA",
			"CN=Management CA,O=Example,C=SE|CN%3DManagement%20CA%2CO%3DExample%2CC%3DSE",
			"a+b|a%2Bb",
			"a/b|a%2Fb",
			"100%|100%25",
			"a?b#c|a%3Fb%23c",
			"Å|%C3%85",
			"-._~|-._~",
			".|%2E",
			"..|%2E%2E",
			"...|...",
			"a.b|a.b" })
	public void pathSegmentIsPercentEncoded(final String value, final String expected) {
		assertEquals(expected, ErceRestCommandBase.encodePathSegment(value));
	}

	@ParameterizedTest
	@CsvSource(delimiter = '|', value = {
			"CN=Example CA,O=Example,C=SE.crl|CN=Example CA,O=Example,C=SE.crl",
			"../../etc/passwd|.._.._etc_passwd",
			"..|__",
			".|_",
			"a\\b:c*d|a_b_c_d",
			"Åäö.pem|Åäö.pem" })
	public void fileNameIsMadeSafe(final String fileName, final String expected) {
		assertEquals(expected, ErceRestCommandBase.toSafeFileName(fileName));
	}

	@Test
	public void getSendsGetToEncodedPathUnderApiRoot() {
		server.respondWith(200, "{}");
		assertEquals(CommandResult.SUCCESS, run(command -> {
			final RestResponse response = command.get("/v1/ca/" + ErceRestCommandBase.encodePathSegment("CN=Example CA")
					+ "/status");
			assertEquals(200, response.getStatusCode());
			assertEquals("{}", response.getBody());
			return CommandResult.SUCCESS;
		}));
		assertEquals("GET", server.getLastMethod());
		assertEquals("/ejbca/ejbca-rest-api/v1/ca/CN%3DExample%20CA/status", server.getLastRawPath());
	}

	@Test
	public void postSendsJsonBody() {
		server.respondWith(201, "{\"result\":\"created\"}");
		final JsonObject body = new JsonObject();
		body.addProperty("name", "Example");
		assertEquals(CommandResult.SUCCESS, run(command -> {
			final RestResponse response = command.post("/v1/test", body);
			assertTrue(response.isSuccess());
			assertEquals("created", JsonUtil.getString(response.getBodyAsJsonObject(), "result"));
			return CommandResult.SUCCESS;
		}));
		assertEquals("POST", server.getLastMethod());
		assertEquals("{\"name\":\"Example\"}", server.getLastBody());
		assertTrue(server.getLastContentType().startsWith("application/json"), server.getLastContentType());
	}

	@Test
	public void putWithoutBodySendsNoBody() {
		server.respondWith(200, "");
		assertEquals(CommandResult.SUCCESS, run(command -> {
			command.put("/v1/test/activate", null);
			return CommandResult.SUCCESS;
		}));
		assertEquals("PUT", server.getLastMethod());
		assertEquals("", server.getLastBody());
	}

	@Test
	public void queryStringIsPassedOn() {
		server.respondWith(200, "");
		assertEquals(CommandResult.SUCCESS, run(command -> {
			command.get("/v1/test?deltacrl=true");
			return CommandResult.SUCCESS;
		}));
		assertEquals("deltacrl=true", server.getLastRawQuery());
	}

	@Test
	public void deleteWithNoContentResponseHasEmptyBody() {
		server.respondWith(204, "");
		assertEquals(CommandResult.SUCCESS, run(command -> {
			final RestResponse response = command.delete("/v1/test/1");
			assertTrue(response.isSuccess());
			assertEquals("", response.getBody());
			return CommandResult.SUCCESS;
		}));
		assertEquals("DELETE", server.getLastMethod());
	}

	@Test
	public void errorStatusIsReportedAsFunctionalFailure() {
		server.respondWith(404, "{\"error_code\":404,\"error_message\":\"Not found\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(command -> {
			final RestResponse response = command.get("/v1/test");
			assertFalse(response.isSuccess());
			assertEquals("Not found", response.getErrorMessage());
			return command.reportFailure(response);
		}));
	}

	@Test
	public void binaryResponseIsKeptIntact() {
		// Not valid UTF-8, so decoding it as text would change it
		final byte[] binary = { 0x30, (byte) 0x82, 0x00, (byte) 0xFF, (byte) 0xC3, 0x28 };
		server.respondWith(200, binary);
		assertEquals(CommandResult.SUCCESS, run(command -> {
			assertArrayEquals(binary, command.get("/v1/ca/test/certificate/download").getBodyBytes());
			return CommandResult.SUCCESS;
		}));
	}

	@Test
	public void noAcceptHeaderIsSent() {
		// EJBCA picks the content type, so endpoints that only produce application/octet-stream or application/zip
		// don't answer 406 Not Acceptable
		server.respondWith(200, "");
		assertEquals(CommandResult.SUCCESS, run(command -> {
			command.get("/v1/test");
			return CommandResult.SUCCESS;
		}));
		assertNull(server.getLastAccept());
	}

	@Test
	public void connectionFailureThrowsRestCallException() {
		final List<String> arguments = baseArguments();
		// .invalid never resolves (RFC 6761), so the request always fails before connecting
		arguments.set(arguments.indexOf(server.getHostname()), "erce.invalid:8443");
		final HelperTestCommand command = new HelperTestCommand(false, c -> {
			assertThrows(RestCallException.class, () -> c.get("/v1/test"));
			return CommandResult.SUCCESS;
		});
		assertEquals(CommandResult.SUCCESS, command.execute(arguments.toArray(new String[0])));
	}

	@Test
	public void pathMustStartWithSlash() {
		assertEquals(CommandResult.SUCCESS, run(command -> {
			assertThrows(IllegalArgumentException.class, () -> command.get("v1/test"));
			return CommandResult.SUCCESS;
		}));
	}

	@Test
	public void secretIsReadFromArgument() {
		final AtomicReference<String> secret = new AtomicReference<>();
		assertEquals(CommandResult.SUCCESS, run(true, (command, parameters) -> {
			secret.set(parameters.get(SECRET_ARG));
			return CommandResult.SUCCESS;
		}, SECRET_ARG, "foo123"));
		assertEquals("foo123", secret.get());
	}

	@Test
	public void secretIsReadFromFile() throws IOException {
		final Path secretFile = tempDir.resolve("secret.txt");
		Files.writeString(secretFile, "foo123 \nsecond line\n");
		final AtomicReference<String> secret = new AtomicReference<>();
		assertEquals(CommandResult.SUCCESS, run(true, (command, parameters) -> {
			secret.set(parameters.get(SECRET_ARG));
			return CommandResult.SUCCESS;
		}, SECRET_ARG, "file:" + secretFile));
		assertEquals("foo123", secret.get());
	}

	@Test
	public void emptySecretFileIsAnError() throws IOException {
		final Path secretFile = tempDir.resolve("empty-secret.txt");
		Files.writeString(secretFile, "");
		assertEquals(CommandResult.CLI_FAILURE, run(true, (command, parameters) -> CommandResult.SUCCESS,
				SECRET_ARG, "file:" + secretFile));
	}

	@Test
	public void missingMandatorySecretIsAnError() {
		assertEquals(CommandResult.CLI_FAILURE, run(true, (command, parameters) -> CommandResult.SUCCESS));
	}

	@Test
	public void missingOptionalSecretIsNull() {
		final AtomicReference<String> secret = new AtomicReference<>("not called");
		assertEquals(CommandResult.SUCCESS, run(false, (command, parameters) -> {
			secret.set(parameters.get(SECRET_ARG));
			return CommandResult.SUCCESS;
		}));
		assertNull(secret.get());
	}

	@Test
	public void jsonOutputIsOffByDefault() {
		assertEquals(CommandResult.SUCCESS, run(command -> {
			assertFalse(command.isJsonOutput());
			return CommandResult.SUCCESS;
		}));
	}

	@Test
	public void jsonOutputIsOnWithFlag() {
		assertEquals(CommandResult.SUCCESS, run(false, (command, parameters) -> {
			assertTrue(command.isJsonOutput());
			return CommandResult.SUCCESS;
		}, "--json"));
	}

	@Test
	public void fileIsWrittenToDestinationWithSafeName() throws IOException {
		final Path destination = Files.createDirectory(tempDir.resolve("destination"));
		final AtomicReference<File> written = new AtomicReference<>();
		assertEquals(CommandResult.SUCCESS, run(false, (command, parameters) -> {
			written.set(command.writeToDestination("../CN=Example CA.crl", "content".getBytes(StandardCharsets.UTF_8)));
			return CommandResult.SUCCESS;
		}, "--destination", destination.toString()));
		assertEquals(destination.resolve(".._CN=Example CA.crl").toFile(), written.get());
		assertArrayEquals("content".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(written.get().toPath()));
	}

	@Test
	public void missingDestinationDirectoryIsAnError() {
		assertEquals(CommandResult.CLI_FAILURE, run(false, (command, parameters) -> CommandResult.SUCCESS,
				"--destination", tempDir.resolve("does-not-exist").toString()));
	}

	@Test
	public void ownOptionWithSharedNameIsLeftToTheCommand() {
		// Commands such as the enroll commands register their own --destination and must still receive it
		final AtomicReference<String> destination = new AtomicReference<>();
		final ErceRestCommandBase command = new ErceRestCommandBase() {
			{
				registerParameter(new Parameter("--destination", "directory", MandatoryMode.OPTIONAL,
						StandaloneMode.FORBID, ParameterMode.ARGUMENT, "Own destination option"));
			}

			@Override
			protected CommandResult execute(final ParameterContainer parameters) {
				destination.set(parameters.get("--destination"));
				return CommandResult.SUCCESS;
			}

			@Override
			public String getMainCommand() {
				return "owndestinationtest";
			}

			@Override
			public String getCommandDescription() {
				return "Own destination test command";
			}

			@Override
			public String getFullHelpText() {
				return getCommandDescription();
			}

			@Override
			protected Logger getLogger() {
				return Logger.getLogger(ErceRestCommandBaseHelpersUnitTest.class);
			}
		};
		final List<String> arguments = baseArguments();
		arguments.addAll(Arrays.asList("--destination", "not-a-directory"));
		assertEquals(CommandResult.SUCCESS, command.execute(arguments.toArray(new String[0])));
		assertEquals("not-a-directory", destination.get());
	}

	private static List<String> baseArguments() {
		return new ArrayList<>(Arrays.asList("--authkeystore", server.getClientKeystore(), "--authkeystorepass",
				LocalRestServer.PASSWORD, "--hostname", server.getHostname(), "--trust-authkeystore-chain"));
	}

	private static CommandResult run(final RequestAction action) {
		return run(false, (command, parameters) -> action.run(command));
	}

	private static CommandResult run(final boolean secretMandatory, final Action action, final String... extraArguments) {
		final List<String> arguments = baseArguments();
		arguments.addAll(Arrays.asList(extraArguments));
		return new HelperTestCommand(secretMandatory, action).execute(arguments.toArray(new String[0]));
	}

	@FunctionalInterface
	private interface RequestAction {
		CommandResult run(HelperTestCommand command) throws Exception;
	}

	@FunctionalInterface
	private interface Action {
		CommandResult run(HelperTestCommand command, ParameterContainer parameters) throws Exception;
	}

	/** Command that registers every opt-in option and runs the test's action. */
	private static class HelperTestCommand extends ErceRestCommandBase {
		private static final Logger log = Logger.getLogger(HelperTestCommand.class);

		private final Action action;

		HelperTestCommand(final boolean secretMandatory, final RequestAction action) {
			this(secretMandatory, (command, parameters) -> action.run(command));
		}

		HelperTestCommand(final boolean secretMandatory, final Action action) {
			this.action = action;
			registerSecretParameter(SECRET_ARG, SECRET_PROMPT_ARG, "Test secret", secretMandatory, "A test secret.");
			registerJsonOutputParameter();
			registerDestinationParameter();
		}

		@Override
		protected CommandResult execute(final ParameterContainer parameters) {
			try {
				return action.run(this, parameters);
			} catch (RuntimeException e) {
				throw e;
			} catch (Exception e) {
				throw new IllegalStateException(e);
			}
		}

		@Override
		public String getMainCommand() {
			return "helpertest";
		}

		@Override
		public String getCommandDescription() {
			return "Helper test command";
		}

		@Override
		public String getFullHelpText() {
			return getCommandDescription();
		}

		@Override
		protected Logger getLogger() {
			return log;
		}
	}
}
