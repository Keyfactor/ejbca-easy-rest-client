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
package com.keyfactor.ejbca.client.configdump;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.LogCapture;
import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;

/**
 * Tests the <code>configdump</code> commands against a local HTTPS server.
 */
public class ConfigDumpCommandsUnitTest extends CertificateCommandUnitTestBase {

	private static final String PATH = "/ejbca/ejbca-rest-api/v1/configdump";
	private static final String DUMP = "{\"certificate-profiles\":{\"Server Profile\":{\"Name\":\"Server Profile\","
			+ "\"Validity\":\"2y\",\"Subject DN\":\"CN=a&b<c>\"}},\"publishers\":{}}";
	private static final String FAILED = "{\"success\":false,\"errors\":[\"Server Profile already exists.  Aborting.\"],"
			+ "\"warnings\":[\"A warning\"]}";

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

	// export

	@Test
	public void exportWritesOneFilePerItemAndNoEmptyDirectories() throws Exception {
		server.respondWith(200, DUMP);
		final Path out = newDirectory();
		try (LogCapture log = new LogCapture(ConfigDumpExportCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ConfigDumpExportCommand(), "--out", out.toString()));
			assertTrue(log.getOutput().contains("Exported 1 item(s)"), log.getOutput());
		}
		assertEquals("GET", server.getLastMethod());
		assertEquals(PATH, server.getLastRawPath());
		assertNull(server.getLastRawQuery());
		final Path file = out.resolve("certificate-profiles").resolve("Server Profile.yaml");
		final String content = Files.readString(file);
		// Not HTML-escaped
		assertTrue(content.contains("CN=a&b<c>"), content);
		assertEquals(JsonUtil.parseObject(DUMP).getAsJsonObject("certificate-profiles").get("Server Profile"),
				JsonUtil.parseObject(content));
		assertFalse(Files.exists(out.resolve("publishers")));
	}

	@Test
	public void exportSendsTheFlagsAndEncodesIncludeAndExclude() throws Exception {
		server.respondWith(200, "{}");
		assertEquals(CommandResult.SUCCESS, run(new ConfigDumpExportCommand(), "--out", newDirectory().toString(),
				"--ignoreerrors", "--defaults", "--externalcas", "--exportCasForPeerImport", "--include",
				"ca:*", "--exclude", "*:Management CA;cryptotoken:A+B"));
		assertEquals("ignoreerrors=true&defaults=true&externalcas=true&exportCasForPeerImport=true&include=ca%3A%2A"
				+ "&exclude=%2A%3AManagement%20CA%3Bcryptotoken%3AA%2BB", server.getLastRawQuery());
	}

	@Test
	public void exportRefusesAnItemNameThatLeavesItsDirectory() throws Exception {
		server.respondWith(200, "{\"publishers\":{\"../evil\":{}}}");
		final Path out = newDirectory();
		try (LogCapture log = new LogCapture(ConfigDumpExportCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new ConfigDumpExportCommand(), "--out", out.toString()));
			assertTrue(log.getOutput().contains("'../evil' can not be used as a file name"), log.getOutput());
		}
		assertFalse(Files.exists(out.resolve("evil.yaml")));
	}

	@Test
	public void exportWithJsonPrintsTheResponse() {
		server.respondWith(200, DUMP);
		try (LogCapture log = new LogCapture(ConfigDumpExportCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ConfigDumpExportCommand(), "--json"));
			assertTrue(log.getOutput().contains(DUMP), log.getOutput());
		}
	}

	@Test
	public void exportWithErrorsPrintsThemAndFails() throws Exception {
		server.respondWith(500, FAILED);
		try (LogCapture log = new LogCapture(ConfigDumpExportCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new ConfigDumpExportCommand(), "--out", newDirectory().toString()));
			assertTrue(log.getOutput().contains("Error: Server Profile already exists."), log.getOutput());
			assertTrue(log.getOutput().contains("Warning: A warning"), log.getOutput());
		}
	}

	@ParameterizedTest
	@CsvSource({ "ca, CA", "certprofile, CERTPROFILE", "Certificate-Profiles, certificate-profiles" })
	public void exportByTypeNormalizesTheType(final String given, final String sent) throws Exception {
		server.respondWith(200, "{}");
		assertEquals(CommandResult.SUCCESS,
				run(new ConfigDumpExportCommand(), "--out", newDirectory().toString(), "--type", given, "--externalcas"));
		assertEquals(PATH + "/" + sent, server.getLastRawPath());
		assertEquals("externalcas=true", server.getLastRawQuery());
	}

	@Test
	public void exportBySettingEncodesTheName() throws Exception {
		server.respondWith(200, "{}");
		assertEquals(CommandResult.SUCCESS, run(new ConfigDumpExportCommand(), "--out", newDirectory().toString(),
				"--type", "CERTPROFILE", "--setting", "Server Profile", "--defaults"));
		assertEquals(PATH + "/CERTPROFILE/Server%20Profile", server.getLastRawPath());
		assertEquals("defaults=true", server.getLastRawQuery());
	}

	@Test
	public void exportOfUnknownTypeOrSettingSaysSo() throws Exception {
		server.respondWith(404, "");
		try (LogCapture log = new LogCapture(ConfigDumpExportCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new ConfigDumpExportCommand(), "--out",
					newDirectory().toString(), "--type", "CA", "--setting", "Nope"));
			assertTrue(log.getOutput().contains("Unknown type or setting"), log.getOutput());
		}
	}

	@Test
	public void exportSettingWithoutTypeIsRejectedLocally() {
		assertRejectedLocally(ConfigDumpExportCommand.class, new ConfigDumpExportCommand(), "--setting requires --type",
				"--setting", "x");
	}

	@Test
	public void exportTypeWithIncludeIsRejectedLocally() {
		assertRejectedLocally(ConfigDumpExportCommand.class, new ConfigDumpExportCommand(),
				"--include can not be combined with --type", "--type", "CA", "--include", "ca:*");
	}

	@Test
	public void exportSettingWithExternalCasIsRejectedLocally() {
		assertRejectedLocally(ConfigDumpExportCommand.class, new ConfigDumpExportCommand(),
				"--externalcas can not be combined with --setting", "--type", "CA", "--setting", "x", "--externalcas");
	}

	@Test
	public void exportZipWithOutIsRejectedLocally() throws Exception {
		assertRejectedLocally(ConfigDumpExportCommand.class, new ConfigDumpExportCommand(),
				"--zip can not be combined with --out", "--zip", newDirectory().resolve("x.zip").toString(), "--out",
				newDirectory().toString());
	}

	@Test
	public void exportZipWritesTheFileOwnerOnly() throws Exception {
		final byte[] zip = { 'P', 'K', 3, 4, 0, 1, 2, (byte) 0xFF };
		server.respondWith(200, zip);
		final Path file = newDirectory().resolve("configdump.zip");
		assertEquals(CommandResult.SUCCESS,
				run(new ConfigDumpExportCommand(), "--zip", file.toString(), "--exclude", "*:Management CA"));
		assertEquals(PATH + "/configdump.zip", server.getLastRawPath());
		assertEquals("exclude=%2A%3AManagement%20CA", server.getLastRawQuery());
		assertArrayEquals(zip, Files.readAllBytes(file));
		if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
			assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
		}
	}

	@Test
	public void exportZipWritesNoFileAfterAnError() throws Exception {
		server.respondWith(500, FAILED);
		final Path file = newDirectory().resolve("configdump.zip");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new ConfigDumpExportCommand(), "--zip", file.toString()));
		assertFalse(Files.exists(file));
	}

	@Test
	public void exportWithUnsafeNameWritesNothing() throws Exception {
		server.respondWith(200, "{\"cas\":{\"A\":{}},\"publishers\":{\"B\":{},\"X/Y\":{}}}");
		final Path out = newDirectory();
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new ConfigDumpExportCommand(), "--out", out.toString()));
		try (var files = Files.list(out)) {
			assertEquals(0, files.count());
		}
	}

	@Test
	public void exportWithNamesThatDifferOnlyInCaseWritesNothing() throws Exception {
		server.respondWith(200, "{\"certificate-profiles\":{\"Server\":{},\"server\":{}}}");
		final Path out = newDirectory();
		try (LogCapture log = new LogCapture(ConfigDumpExportCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new ConfigDumpExportCommand(), "--out", out.toString()));
			assertTrue(log.getOutput().contains("'Server' and 'server' differ only in case"), log.getOutput());
		}
		try (var files = Files.list(out)) {
			assertEquals(0, files.count());
		}
	}

	@Test
	public void exportWarnsAboutFilesFromAnEarlierExport() throws Exception {
		server.respondWith(200, DUMP);
		final Path out = newDirectory();
		Files.createDirectory(out.resolve("certificate-profiles"));
		Files.writeString(out.resolve("certificate-profiles").resolve("Deleted.yaml"), "{}");
		try (LogCapture log = new LogCapture(ConfigDumpExportCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ConfigDumpExportCommand(), "--out", out.toString()));
			assertTrue(log.getOutput().contains("Deleted.yaml is not part of this export"), log.getOutput());
			assertFalse(log.getOutput().contains("Server Profile.yaml is not part"), log.getOutput());
		}
		assertTrue(Files.exists(out.resolve("certificate-profiles").resolve("Deleted.yaml")));
	}

	@Test
	public void exportZipToMissingDirectoryIsRejectedLocally() throws Exception {
		assertRejectedLocally(ConfigDumpExportCommand.class, new ConfigDumpExportCommand(), "was not a directory",
				"--zip", newDirectory().resolve("missing").resolve("configdump.zip").toString());
	}

	@Test
	public void exportZipToADirectoryIsRejectedLocally() throws Exception {
		final Path directory = newDirectory();
		assertRejectedLocally(ConfigDumpExportCommand.class, new ConfigDumpExportCommand(), "is a directory", "--zip",
				directory.toString());
		assertTrue(Files.isDirectory(directory));
	}

	@Test
	public void checkFileNameRefusesUnsafeNames() {
		for (final String name : new String[] { "", " ", ".", "..", "a/b", "a\\b", "a\0b" }) {
			assertThrows(IllegalArgumentException.class, () -> ConfigDumpExportCommand.checkFileName(name), name);
		}
		assertEquals("Server Profile..v2", ConfigDumpExportCommand.checkFileName("Server Profile..v2"));
	}

	// import

	@Test
	public void importSendsTheDirectoryAsJsonWithCanonicalOptions() throws Exception {
		server.respondWith(200, "{\"success\":true,\"errors\":[],\"warnings\":[]}");
		final Path in = newDirectory();
		Files.createDirectory(in.resolve("certificate-profiles"));
		Files.writeString(in.resolve("certificate-profiles").resolve("Server Profile.yaml"),
				"{\n  \"Name\" : \"Server Profile\",\n  \"Validity\" : \"2y\"\n}\n");
		// Old versions read files with unquoted member names
		Files.writeString(in.resolve("certificate-profiles").resolve("Legacy.yaml"), "{ Name: \"Legacy\" }");
		Files.writeString(in.resolve("certificate-profiles").resolve("notes.txt"), "not imported");
		Files.createDirectory(in.resolve("publishers"));
		try (LogCapture log = new LogCapture(ConfigDumpImportCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ConfigDumpImportCommand(), "--in", in.toString(),
					"--overwrite", "YES", "--resolve", "usedefault", "--initialize", "--expand"));
			assertTrue(log.getOutput().contains("ConfigDump import was successful."), log.getOutput());
		}
		assertEquals("POST", server.getLastMethod());
		assertEquals(PATH, server.getLastRawPath());
		assertEquals("initialize=true&overwrite=yes&resolve=useDefault&expand=true", server.getLastRawQuery());
		assertTrue(server.getLastContentType().startsWith("application/json"), server.getLastContentType());
		final JsonObject body = lastRequest();
		final JsonObject profiles = body.getAsJsonObject("certificate-profiles");
		assertEquals(2, profiles.size());
		assertEquals("2y", profiles.getAsJsonObject("Server Profile").get("Validity").getAsString());
		assertEquals("Legacy", profiles.getAsJsonObject("Legacy").get("Name").getAsString());
		assertTrue(body.getAsJsonObject("publishers").isEmpty());
	}

	@Test
	public void importSendsTheDefaultsWithoutOptions() throws Exception {
		server.respondWith(200, "{\"success\":true}");
		assertEquals(CommandResult.SUCCESS, run(new ConfigDumpImportCommand(), "--in", newDirectory().toString()));
		assertEquals("overwrite=abort&resolve=abort", server.getLastRawQuery());
	}

	@Test
	public void exportedDirectoryImportsAsTheSameJson() throws Exception {
		server.respondWith(200, DUMP);
		final Path out = newDirectory();
		assertEquals(CommandResult.SUCCESS, run(new ConfigDumpExportCommand(), "--out", out.toString()));
		final JsonObject expected = JsonUtil.parseObject(DUMP);
		expected.remove("publishers");
		assertEquals(expected, ConfigDumpImportCommand.readDump(out.toString()));
	}

	@Test
	public void importThatEjbcaReportsAsFailedFails() throws Exception {
		server.respondWith(200, FAILED);
		try (LogCapture log = new LogCapture(ConfigDumpImportCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new ConfigDumpImportCommand(), "--in", newDirectory().toString()));
			assertTrue(log.getOutput().contains("Error: Server Profile already exists."), log.getOutput());
			assertTrue(log.getOutput().contains("ConfigDump import failed."), log.getOutput());
			assertFalse(log.getOutput().contains("successful"), log.getOutput());
		}
	}

	@Test
	public void importWithHttpErrorFails() throws Exception {
		server.respondWith(400, "{\"error_code\":400,\"error_message\":\"Bad configdump\"}");
		try (LogCapture log = new LogCapture(ConfigDumpImportCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new ConfigDumpImportCommand(), "--in", newDirectory().toString()));
			assertTrue(log.getOutput().contains("Bad configdump"), log.getOutput());
		}
	}

	@Test
	public void importWithUnknownOptionIsRejectedLocally() throws Exception {
		assertRejectedLocally(ConfigDumpImportCommand.class, new ConfigDumpImportCommand(),
				"'default' is not a valid option for --resolve", "--in", newDirectory().toString(), "--resolve",
				"default");
	}

	@Test
	public void importOfFileThatIsNotJsonIsRejectedLocally() throws Exception {
		final Path in = newDirectory();
		Files.createDirectory(in.resolve("publishers"));
		Files.writeString(in.resolve("publishers").resolve("Real.yaml"), "Name: Real\nType: LDAP\n");
		assertRejectedLocally(ConfigDumpImportCommand.class, new ConfigDumpImportCommand(),
				"does not hold JSON as written by configdump export", "--in", in.toString());
	}

	@Test
	public void importOfEmptyFileIsRejectedLocally() throws Exception {
		final Path in = newDirectory();
		Files.createDirectory(in.resolve("publishers"));
		Files.writeString(in.resolve("publishers").resolve("Truncated.yaml"), "  \n");
		assertRejectedLocally(ConfigDumpImportCommand.class, new ConfigDumpImportCommand(), "the file is empty", "--in",
				in.toString());
	}

	@Test
	public void importSkipsHiddenDirectories() throws Exception {
		final Path in = newDirectory();
		Files.createDirectory(in.resolve(".git"));
		Files.writeString(in.resolve(".git").resolve("config.yaml"), "{}");
		Files.createDirectory(in.resolve("publishers"));
		assertEquals(Set.of("publishers"), ConfigDumpImportCommand.readDump(in.toString()).keySet());
	}

	/** Writes a file holding windows-1252 for Å, which is not valid UTF-8, as versions before 2.7.0 could. */
	private static Path writeWindows1252Dump() throws Exception {
		final Path in = newDirectory();
		Files.createDirectory(in.resolve("certification-authorities"));
		Files.write(in.resolve("certification-authorities").resolve("Old.yaml"),
				"{\"Name\": \"\u00c5 CA\"}".getBytes(Charset.forName("windows-1252")));
		return in;
	}

	@Test
	public void importReadsAFileThatIsNotUtf8InThePlatformCharset() throws Exception {
		final Path in = writeWindows1252Dump();
		final String nativeEncoding = System.getProperty("native.encoding");
		System.setProperty("native.encoding", "windows-1252");
		try (LogCapture log = new LogCapture(ConfigDumpImportCommand.class)) {
			assertEquals("\u00c5 CA", ConfigDumpImportCommand.readDump(in.toString())
					.getAsJsonObject("certification-authorities").getAsJsonObject("Old").get("Name").getAsString());
			assertTrue(log.getOutput().contains("is not UTF-8, so it was read as windows-1252"), log.getOutput());
		} finally {
			System.setProperty("native.encoding", nativeEncoding);
		}
	}

	@Test
	public void importOfAFileThatIsNotUtf8IsRejectedOnAUtf8Platform() throws Exception {
		final Path in = writeWindows1252Dump();
		final String nativeEncoding = System.getProperty("native.encoding");
		System.setProperty("native.encoding", "UTF-8");
		try {
			assertRejectedLocally(ConfigDumpImportCommand.class, new ConfigDumpImportCommand(), "the file is not UTF-8",
					"--in", in.toString());
		} finally {
			System.setProperty("native.encoding", nativeEncoding);
		}
	}

	@Test
	public void importReadsUtf8() throws Exception {
		final Path in = newDirectory();
		Files.createDirectory(in.resolve("certification-authorities"));
		Files.writeString(in.resolve("certification-authorities").resolve("New.yaml"), "{\"Name\": \"Å CA\"}",
				StandardCharsets.UTF_8);
		assertEquals("Å CA", ConfigDumpImportCommand.readDump(in.toString())
				.getAsJsonObject("certification-authorities").getAsJsonObject("New").get("Name").getAsString());
	}

	@Test
	public void importZipSendsEveryPart() throws Exception {
		server.respondWith(200, "{\"success\":true,\"errors\":[],\"warnings\":[\"Skipped Server Profile\"]}");
		final Path zip = newDirectory().resolve("configdump.zip");
		Files.write(zip, new byte[] { 'P', 'K', 3, 4, 9, 9 });
		try (LogCapture log = new LogCapture(ConfigDumpImportCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ConfigDumpImportCommand(), "--zip", zip.toString(),
					"--overwrite", "skip", "--continue", "--expand"));
			assertTrue(log.getOutput().contains("Warning: Skipped Server Profile"), log.getOutput());
		}
		assertEquals("POST", server.getLastMethod());
		assertEquals(PATH + "/configdump.zip", server.getLastRawPath());
		assertEquals("expand=true", server.getLastRawQuery());
		assertTrue(server.getLastContentType().startsWith("multipart/form-data"), server.getLastContentType());
		final String body = new String(server.getLastBodyBytes(), StandardCharsets.ISO_8859_1);
		assertTrue(body.contains("name=\"zipfile\"; filename=\"configdump.zip\""), body);
		assertTrue(body.contains("PK\u0003\u0004\u0009\u0009"), body);
		assertPart(body, "ignoreerrors", "false");
		assertPart(body, "initialize", "false");
		assertPart(body, "continue", "true");
		assertPart(body, "overwrite", "skip");
		assertPart(body, "resolve", "abort");
	}

	private static void assertPart(final String body, final String name, final String value) {
		final int start = body.indexOf("name=\"" + name + "\"");
		assertTrue(start >= 0, "No part " + name + " in " + body);
		final int valueStart = body.indexOf("\r\n\r\n", start) + 4;
		assertEquals(value, body.substring(valueStart, body.indexOf("\r\n", valueStart)), name);
	}

	@Test
	public void importZipWithInIsRejectedLocally() throws Exception {
		assertRejectedLocally(ConfigDumpImportCommand.class, new ConfigDumpImportCommand(),
				"--zip can not be combined with --in", "--zip", "configdump.zip", "--in", newDirectory().toString());
	}

	@Test
	public void importOfMissingZipIsRejectedLocally() throws Exception {
		assertRejectedLocally(ConfigDumpImportCommand.class, new ConfigDumpImportCommand(), "was not found", "--zip",
				newDirectory().resolve("missing.zip").toString());
	}
}
