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
package com.keyfactor.ejbca.client.endentity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.LogCapture;
import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;

/**
 * Tests the <code>endentity</code> commands against a local HTTPS server.
 */
public class EndEntityCommandsUnitTest extends CertificateCommandUnitTestBase {

	private static final String V1 = "/ejbca/ejbca-rest-api/v1/endentity";
	private static final String V2 = "/ejbca/ejbca-rest-api/v2/endentity";

	private static final String WAITING = "{\"request_id\":4321,\"info_message\":\"Waiting for approval\"}";
	private static final String NOT_FOUND = "{\"error_code\":404,\"error_message\":\"Could not find End Entity for the "
			+ "username='nobody'\"}";

	/** The options every add and edit needs. */
	private static final String[] MANDATORY_DATA = { "--username", "server01", "--subjectdn", "CN=server01.example.com",
			"--ca", "ServerCA", "--certificateprofile", "SERVER", "--endentityprofile", "ServerEEP", "--token", "p12" };

	private static String[] with(final String[] base, final String... more) {
		final List<String> all = new ArrayList<>(Arrays.asList(base));
		all.addAll(Arrays.asList(more));
		return all.toArray(new String[0]);
	}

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

	// add

	@Test
	public void addSendsEverySnakeCaseMember() throws Exception {
		server.respondWith(200, "");
		final String extensionData = writeFile("extensions.json", "[{\"name\":\"1.2.3.4\",\"value\":\"3003020105\"}]");
		final String customData = writeFile("custom.json", "[{\"name\":\"customdata_X\",\"value\":\"x\"}]");
		try (LogCapture log = new LogCapture(AddEndEntityCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new AddEndEntityCommand(), with(MANDATORY_DATA, "--password",
					"foo123", "--subjectaltname", "dNSName=server01.example.com", "--email", "admin@example.com",
					"--keyrecoverable", "--sendnotification", "--starttime", "2026-06-15 14:07:09", "--endtime",
					"2027-06-15 14:07:09", "--certificateserialnumber", "1A2b", "--cardnumber", "12345",
					"--accountbindingid", "eab-1", "--extensiondatafile", extensionData, "--customdatafile", customData)));
			assertTrue(log.getOutput().contains("End entity server01 added."), log.getOutput());
		}
		assertEquals("POST", server.getLastMethod());
		assertEquals(V1, server.getLastRawPath());
		final JsonObject request = lastRequest();
		assertEquals(Set.of("username", "password", "subject_dn", "subject_alt_name", "email", "extension_data",
				"custom_data", "ca_name", "certificate_profile_name", "end_entity_profile_name", "token",
				"account_binding_id", "key_recoverable", "send_notification", "start_time", "end_time",
				"certificate_serial_number", "card_number"), request.keySet());
		assertEquals("server01", request.get("username").getAsString());
		assertEquals("foo123", request.get("password").getAsString());
		assertEquals("CN=server01.example.com", request.get("subject_dn").getAsString());
		assertEquals("ServerCA", request.get("ca_name").getAsString());
		assertEquals("P12", request.get("token").getAsString());
		assertTrue(request.get("key_recoverable").getAsBoolean());
		assertEquals("2026-06-15 14:07:09", request.get("start_time").getAsString());
		// Hex 1A2B, sent as a JSON number
		assertTrue(request.get("certificate_serial_number").getAsJsonPrimitive().isNumber());
		assertEquals(6699, request.get("certificate_serial_number").getAsInt());
		assertEquals("1.2.3.4", request.getAsJsonArray("extension_data").get(0).getAsJsonObject().get("name").getAsString());
		assertEquals("x", request.getAsJsonArray("custom_data").get(0).getAsJsonObject().get("value").getAsString());
	}

	@Test
	public void addSendsOnlyTheGivenOptionsAndNoStatus() {
		server.respondWith(200, "");
		assertEquals(CommandResult.SUCCESS, run(new AddEndEntityCommand(), MANDATORY_DATA));
		assertEquals(Set.of("username", "subject_dn", "ca_name", "certificate_profile_name", "end_entity_profile_name",
				"token"), lastRequest().keySet());
	}

	@Test
	public void addReadsThePasswordFromAFile() throws Exception {
		server.respondWith(200, "");
		final String passwordFile = writeFile("password.txt", "secret123\n");
		assertEquals(CommandResult.SUCCESS, run(new AddEndEntityCommand(), with(MANDATORY_DATA, "--password",
				"file:" + passwordFile)));
		assertEquals("secret123", lastRequest().get("password").getAsString());
	}

	@ParameterizedTest
	@ValueSource(strings = { "--subjectdn", "--ca", "--certificateprofile", "--endentityprofile", "--token", "--username" })
	public void addWithoutAMandatoryOptionSendsNoRequest(final String argument) {
		final List<String> arguments = new ArrayList<>(Arrays.asList(MANDATORY_DATA));
		final int index = arguments.indexOf(argument);
		arguments.remove(index + 1);
		arguments.remove(index);
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, run(new AddEndEntityCommand(), arguments.toArray(new String[0])));
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void addWithABlankUsernameSendsNoRequest() {
		final String[] arguments = MANDATORY_DATA.clone();
		arguments[1] = " ";
		assertRejectedLocally(AddEndEntityCommand.class, new AddEndEntityCommand(), "--username can not be blank",
				arguments);
	}

	@Test
	public void addWithAnUnknownTokenTypeSendsNoRequest() {
		final String[] arguments = MANDATORY_DATA.clone();
		arguments[arguments.length - 1] = "PKCS11";
		assertRejectedLocally(AddEndEntityCommand.class, new AddEndEntityCommand(), "--token must be one of", arguments);
	}

	@ParameterizedTest
	@ValueSource(strings = { "2026-06-15T14:07:09", "2026-06-15", "2026-02-30 10:00:00", "2026-06-15 14:07:09+01:00" })
	public void addWithAStartTimeInTheWrongFormatSendsNoRequest(final String time) {
		assertRejectedLocally(AddEndEntityCommand.class, new AddEndEntityCommand(), "--starttime must be a date and time",
				with(MANDATORY_DATA, "--starttime", time));
	}

	@ParameterizedTest
	@ValueSource(strings = { "0x1A", "XYZ", "0", "-1", "+1A", "00" })
	public void addWithAnInvalidSerialNumberSendsNoRequest(final String serialNumber) {
		assertRejectedLocally(AddEndEntityCommand.class, new AddEndEntityCommand(), "--certificateserialnumber must be",
				with(MANDATORY_DATA, "--certificateserialnumber", serialNumber));
	}

	@ParameterizedTest
	@ValueSource(strings = { "{\"name\":\"a\",\"value\":\"b\"}", "[\"a\"]", "[{\"name\":\"a\"}]",
			"[{\"name\":\"\",\"value\":\"b\"}]", "[{\"name\":\"a\",\"value\":5}]" })
	public void addWithAnInvalidDataFileSendsNoRequest(final String content) throws Exception {
		final String file = writeFile("custom.json", content);
		assertRejectedLocally(AddEndEntityCommand.class, new AddEndEntityCommand(), "must hold a JSON array",
				with(MANDATORY_DATA, "--customdatafile", file));
	}

	@Test
	public void addWithAMissingDataFileSendsNoRequest() throws Exception {
		assertRejectedLocally(AddEndEntityCommand.class, new AddEndEntityCommand(), "was not found",
				with(MANDATORY_DATA, "--extensiondatafile", newDirectory().resolve("missing.json").toString()));
	}

	@Test
	public void addOfAnExistingUsernameIsAFunctionalFailure() {
		server.respondWith(409, "{\"error_code\":409,\"error_message\":\"User server01 already exists.\"}");
		try (LogCapture log = new LogCapture(AddEndEntityCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new AddEndEntityCommand(), MANDATORY_DATA));
			assertTrue(log.getOutput().contains("User server01 already exists."), log.getOutput());
		}
	}

	// edit

	@Test
	public void editSendsTheStatus() {
		server.respondWith(200, "");
		assertEquals(CommandResult.SUCCESS,
				run(new EditEndEntityCommand(), with(MANDATORY_DATA, "--status", "generated")));
		assertEquals("POST", server.getLastMethod());
		assertEquals(V1 + "/edit", server.getLastRawPath());
		assertEquals("GENERATED", lastRequest().get("status").getAsString());
		assertEquals("server01", lastRequest().get("username").getAsString());
	}

	@Test
	public void editWithoutStatusSendsNoRequest() {
		// Without a status, EJBCA would set the end entity back to NEW
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, run(new EditEndEntityCommand(), MANDATORY_DATA));
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void editWithAnUnknownStatusSendsNoRequest() {
		assertRejectedLocally(EditEndEntityCommand.class, new EditEndEntityCommand(), "--status must be one of",
				with(MANDATORY_DATA, "--status", "ACTIVE"));
	}

	@Test
	public void editNotModifiedIsAFunctionalFailure() {
		server.respondWith(304, "");
		try (LogCapture log = new LogCapture(EditEndEntityCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new EditEndEntityCommand(), with(MANDATORY_DATA, "--status", "NEW")));
			assertTrue(log.getOutput().contains("EJBCA did not change the end entity"), log.getOutput());
			// Found in QA: EJBCA answers 304 for an unknown username too
			assertTrue(log.getOutput().contains("also answers this when the end entity does not exist"), log.getOutput());
		}
	}

	// setstatus

	@Test
	public void setStatusEncodesTheUsernameAndLeavesOutAMissingPassword() {
		server.respondWith(200, "");
		assertEquals(CommandResult.SUCCESS, run(new SetEndEntityStatusCommand(), "--username", "John Doe/1", "--status",
				"new", "--token", "USERGENERATED"));
		assertEquals("POST", server.getLastMethod());
		assertEquals(V1 + "/John%20Doe%2F1/setstatus", server.getLastRawPath());
		assertEquals("{\"status\":\"NEW\",\"token\":\"USERGENERATED\"}", lastRequest().toString());
	}

	@Test
	public void setStatusSendsThePassword() {
		server.respondWith(200, "");
		assertEquals(CommandResult.SUCCESS, run(new SetEndEntityStatusCommand(), "--username", "server01", "--status",
				"NEW", "--token", "P12", "--password", "foo123"));
		assertEquals("foo123", lastRequest().get("password").getAsString());
	}

	@Test
	public void setStatusWithoutTokenSendsNoRequest() {
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE,
				run(new SetEndEntityStatusCommand(), "--username", "server01", "--status", "NEW"));
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void setStatusWithAnUnknownStatusSendsNoRequest() {
		assertRejectedLocally(SetEndEntityStatusCommand.class, new SetEndEntityStatusCommand(), "--status must be one of",
				"--username", "server01", "--status", "ENABLED", "--token", "P12");
	}

	@Test
	public void setStatusOfAnUnknownEndEntityIsAFunctionalFailure() {
		server.respondWith(404, NOT_FOUND);
		try (LogCapture log = new LogCapture(SetEndEntityStatusCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new SetEndEntityStatusCommand(), "--username", "nobody",
					"--status", "NEW", "--token", "P12"));
			assertTrue(log.getOutput().contains("Could not find End Entity"), log.getOutput());
		}
	}

	// revoke

	@Test
	public void revokeMapsEachReasonToItsCode() {
		server.respondWith(200, "");
		for (final Map.Entry<String, Integer> reason : RevokeEndEntityCommand.REASON_CODES.entrySet()) {
			assertEquals(CommandResult.SUCCESS, run(new RevokeEndEntityCommand(), "--username", "server01", "--reason",
					reason.getKey().toLowerCase()));
			assertEquals(reason.getValue().intValue(), lastRequest().get("reason_code").getAsInt(), reason.getKey());
		}
	}

	@Test
	public void revokeSendsPutWithDeleteFalseAndUnspecifiedByDefault() {
		server.respondWith(200, "");
		assertEquals(CommandResult.SUCCESS, run(new RevokeEndEntityCommand(), "--username", "John Doe"));
		assertEquals("PUT", server.getLastMethod());
		assertEquals(V1 + "/John%20Doe/revoke", server.getLastRawPath());
		assertEquals("{\"reason_code\":0,\"delete\":false}", lastRequest().toString());
	}

	@Test
	public void revokeWithDeleteSendsDeleteTrue() {
		server.respondWith(200, "");
		try (LogCapture log = new LogCapture(RevokeEndEntityCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new RevokeEndEntityCommand(), "--username", "server01", "--reason",
					"KEY_COMPROMISE", "--delete"));
			assertTrue(log.getOutput().contains("with reason KEY_COMPROMISE, and the delete of the end entity."), log.getOutput());
			// Found in QA: a second revoke also succeeds, and keeps the earlier reason
			assertTrue(log.getOutput().contains("its certificates keep their earlier reason"), log.getOutput());
		}
		assertEquals("{\"reason_code\":1,\"delete\":true}", lastRequest().toString());
	}

	@ParameterizedTest
	@ValueSource(strings = { "NOT_REVOKED", "7", "UNKNOWN" })
	public void revokeWithAnInvalidReasonSendsNoRequest(final String reason) {
		assertRejectedLocally(RevokeEndEntityCommand.class, new RevokeEndEntityCommand(), "--reason must be one of",
				"--username", "server01", "--reason", reason);
	}

	@ParameterizedTest
	@ValueSource(strings = { ".", ".." })
	public void dotSegmentUsernamesAreSentAsNames(final String username) {
		// Not encoded, the HTTP client or the server would remove them and send the request to another path
		server.respondWith(200, "");
		assertEquals(CommandResult.SUCCESS, run(new RevokeEndEntityCommand(), "--username", username));
		assertEquals(V1 + "/" + username.replace(".", "%2E") + "/revoke", server.getLastRawPath());
		assertEquals(CommandResult.SUCCESS, run(new DeleteEndEntityCommand(), "--username", username));
		assertEquals(V1 + "/" + username.replace(".", "%2E"), server.getLastRawPath());
	}

	@Test
	public void revokeOfARevokedEndEntityIsAFunctionalFailure() {
		server.respondWith(409, "{\"error_code\":409,\"error_message\":\"Already revoked.\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new RevokeEndEntityCommand(), "--username", "server01"));
	}

	// delete

	@Test
	public void deleteSendsDeleteToTheEncodedPath() {
		server.respondWith(200, "");
		try (LogCapture log = new LogCapture(DeleteEndEntityCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new DeleteEndEntityCommand(), "--username", "a+b%c"));
			// Found in QA: EJBCA answers 200 for an unknown username too, so the output does not claim it existed
			assertTrue(log.getOutput().contains("EJBCA accepted the delete of end entity a+b%c. It gives the same answer "
					+ "when the end entity does not exist."), log.getOutput());
		}
		assertEquals("DELETE", server.getLastMethod());
		assertEquals(V1 + "/a%2Bb%25c", server.getLastRawPath());
	}

	@Test
	public void deleteFailureIsAFunctionalFailure() {
		server.respondWith(403, "{\"error_code\":403,\"error_message\":\"Not authorized.\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new DeleteEndEntityCommand(), "--username", "server01"));
	}

	// waiting for approval

	@Test
	public void waitingForApprovalPrintsTheRequestIdAndIsAFunctionalFailure() {
		server.respondWith(202, WAITING);
		final List<Supplier<ErceRestCommandBase>> commands = List.of(AddEndEntityCommand::new, EditEndEntityCommand::new,
				SetEndEntityStatusCommand::new, RevokeEndEntityCommand::new);
		final List<String[]> arguments = List.of(MANDATORY_DATA, with(MANDATORY_DATA, "--status", "NEW"),
				new String[] { "--username", "server01", "--status", "NEW", "--token", "P12" },
				new String[] { "--username", "server01" });
		final List<Class<?>> loggers = List.of(AddEndEntityCommand.class, EditEndEntityCommand.class,
				SetEndEntityStatusCommand.class, RevokeEndEntityCommand.class);
		for (int i = 0; i < commands.size(); i++) {
			try (LogCapture log = new LogCapture(loggers.get(i))) {
				assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(commands.get(i).get(), arguments.get(i)));
				assertTrue(log.getOutput().contains("waiting for approval: Waiting for approval"), log.getOutput());
				assertTrue(log.getOutput().contains("Approval request ID: 4321"), log.getOutput());
				assertTrue(log.getOutput().contains("approval status --requestid 4321"), log.getOutput());
				assertFalse(log.getOutput().contains("certificate finalize"), log.getOutput());
			}
		}
	}

	// search

	@Test
	public void searchSendsCriteriaPaginationAndSort() {
		server.respondWith(200, "{\"end_entities\":[],\"more_results\":false}");
		assertEquals(CommandResult.SUCCESS, run(new SearchEndEntitiesCommand(), "--username", "server", "--match",
				"equal_case_sensitive", "--ca", "ServerCA", "--certificateprofile", "SERVER", "--endentityprofile",
				"ServerEEP", "--status", "new, generated", "--modifiedafter", "2026-01-01", "--modifiedbefore",
				"2026-12-31 23:59", "--pagesize", "10", "--page", "3", "--sortby", "update_time", "--sortorder", "desc"));
		assertEquals("POST", server.getLastMethod());
		assertEquals(V2 + "/search", server.getLastRawPath());
		final JsonObject request = lastRequest();
		assertEquals(Set.of("max_number_of_results", "current_page", "criteria", "sort_operation"), request.keySet());
		assertEquals(10, request.get("max_number_of_results").getAsInt());
		assertEquals(3, request.get("current_page").getAsInt());
		assertEquals("{\"property\":\"UPDATE_TIME\",\"operation\":\"DESC\"}", request.get("sort_operation").toString());
		final JsonArray criteria = request.getAsJsonArray("criteria");
		assertEquals("[{\"property\":\"USERNAME\",\"value\":\"server\",\"operation\":\"EQUAL_CASE_SENSITIVE\"},"
				+ "{\"property\":\"CA\",\"value\":\"ServerCA\",\"operation\":\"EQUAL\"},"
				+ "{\"property\":\"CERTIFICATE_PROFILE\",\"value\":\"SERVER\",\"operation\":\"EQUAL\"},"
				+ "{\"property\":\"END_ENTITY_PROFILE\",\"value\":\"ServerEEP\",\"operation\":\"EQUAL\"},"
				+ "{\"property\":\"MODIFIED_AFTER\",\"value\":\"2026-01-01\",\"operation\":\"EQUAL\"},"
				+ "{\"property\":\"MODIFIED_BEFORE\",\"value\":\"2026-12-31 23:59\",\"operation\":\"EQUAL\"},"
				+ "{\"property\":\"STATUS\",\"value\":\"NEW\",\"operation\":\"EQUAL\"},"
				+ "{\"property\":\"STATUS\",\"value\":\"GENERATED\",\"operation\":\"EQUAL\"}]", criteria.toString());
	}

	@Test
	public void searchUsesLikeAndTheDefaultPageByDefault() {
		server.respondWith(200, "{\"end_entities\":[],\"more_results\":false}");
		assertEquals(CommandResult.SUCCESS, run(new SearchEndEntitiesCommand(), "--query", "example"));
		assertEquals("{\"max_number_of_results\":" + SearchEndEntitiesCommand.DEFAULT_PAGE_SIZE + ",\"current_page\":1,"
				+ "\"criteria\":[{\"property\":\"QUERY\",\"value\":\"example\",\"operation\":\"LIKE\"}]}",
				lastRequest().toString());
	}

	@Test
	public void searchPrintsEndEntitiesAndTheNextPage() {
		server.respondWith(200, "{\"end_entities\":[{\"username\":\"server01\",\"dn\":\"CN=server01.example.com\","
				+ "\"subject_alt_name\":\"dNSName=server01.example.com\",\"email\":null,\"status\":\"GENERATED\","
				+ "\"token\":\"P12\",\"extension_data\":[]}],\"more_results\":true}");
		try (LogCapture log = new LogCapture(SearchEndEntitiesCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new SearchEndEntitiesCommand(), "--status", "GENERATED", "--page", "2"));
			final String output = log.getOutput();
			assertTrue(output.contains("server01  CN=server01.example.com  GENERATED  token P12  alt name: "
					+ "dNSName=server01.example.com"), output);
			assertFalse(output.contains("e-mail"), output);
			assertTrue(output.contains("1 end entity found on page 2."), output);
			assertTrue(output.contains("Run again with --page 3"), output);
		}
	}

	@Test
	public void searchWithJsonPrintsTheRawResponse() {
		final String body = "{\"end_entities\":[],\"more_results\":false}";
		server.respondWith(200, body);
		try (LogCapture log = new LogCapture(SearchEndEntitiesCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new SearchEndEntitiesCommand(), "--query", "x", "--json"));
			assertEquals(body, log.getOutput().trim());
		}
	}

	@Test
	public void searchWithoutCriteriaSendsNoRequest() {
		assertRejectedLocally(SearchEndEntitiesCommand.class, new SearchEndEntitiesCommand(),
				"Give at least one search option", "--sortby", "USERNAME", "--pagesize", "10");
	}

	@Test
	public void searchWithTwoTextCriteriaSendsNoRequest() {
		assertRejectedLocally(SearchEndEntitiesCommand.class, new SearchEndEntitiesCommand(), "Give only one of",
				"--query", "x", "--subjectdn", "CN=x");
	}

	@Test
	public void searchQueryCaseSensitiveSendsNoRequest() {
		assertRejectedLocally(SearchEndEntitiesCommand.class, new SearchEndEntitiesCommand(),
				"--query can not be compared with EQUAL_CASE_SENSITIVE", "--query", "x", "--match", "EQUAL_CASE_SENSITIVE");
	}

	@ParameterizedTest
	@ValueSource(strings = { "0", "1001", "ten" })
	public void searchWithAnInvalidPageSizeSendsNoRequest(final String pageSize) {
		assertRejectedLocally(SearchEndEntitiesCommand.class, new SearchEndEntitiesCommand(),
				"--pagesize must be an integer from 1 to 1000", "--query", "x", "--pagesize", pageSize);
	}

	@Test
	public void searchWithAnInvalidPageSendsNoRequest() {
		assertRejectedLocally(SearchEndEntitiesCommand.class, new SearchEndEntitiesCommand(),
				"--page must be an integer from 1 up", "--query", "x", "--page", "0");
	}

	@Test
	public void searchWithAnUnknownStatusSendsNoRequest() {
		assertRejectedLocally(SearchEndEntitiesCommand.class, new SearchEndEntitiesCommand(), "Unknown status 'ACTIVE'",
				"--status", "NEW,ACTIVE");
	}

	@ParameterizedTest
	@ValueSource(strings = { "CREATED_DATE", "ISSUER_DN" })
	public void searchWithAnUnknownSortPropertySendsNoRequest(final String sortBy) {
		assertRejectedLocally(SearchEndEntitiesCommand.class, new SearchEndEntitiesCommand(), "--sortby must be one of",
				"--query", "x", "--sortby", sortBy);
	}

	@Test
	public void searchWithMatchButNoTextOptionSendsNoRequest() {
		assertRejectedLocally(SearchEndEntitiesCommand.class, new SearchEndEntitiesCommand(),
				"--match only applies to --query, --username and --subjectdn", "--status", "NEW", "--match", "EQUAL");
	}

	@Test
	public void searchWithSortOrderWithoutSortBySendsNoRequest() {
		assertRejectedLocally(SearchEndEntitiesCommand.class, new SearchEndEntitiesCommand(), "--sortorder requires",
				"--query", "x", "--sortorder", "ASC");
	}

	@Test
	public void searchErrorIsAFunctionalFailure() {
		server.respondWith(400, "{\"error_code\":400,\"error_message\":\"Invalid search criteria content, unknown CA.\"}");
		try (LogCapture log = new LogCapture(SearchEndEntitiesCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new SearchEndEntitiesCommand(), "--ca", "NoSuchCA"));
			assertTrue(log.getOutput().contains("unknown CA"), log.getOutput());
		}
	}

	// profiles and profile

	@Test
	public void profilesListsTheAuthorizedProfiles() {
		server.respondWith(200, "{\"end_entitie_profiles\":[{\"name\":\"ServerEEP\",\"id\":123,\"description\":"
				+ "\"Servers\"},{\"name\":\"EMPTY\",\"id\":1,\"description\":null}]}");
		try (LogCapture log = new LogCapture(ListEndEntityProfilesCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ListEndEntityProfilesCommand()));
			final String output = log.getOutput();
			assertTrue(output.contains("ServerEEP (ID 123): Servers"), output);
			assertTrue(output.contains("EMPTY (ID 1)"), output);
			assertTrue(output.contains("2 end entity profile(s)."), output);
		}
		assertEquals("GET", server.getLastMethod());
		assertEquals(V2 + "/profiles/authorized", server.getLastRawPath());
	}

	@Test
	public void profileShowsWhatTheProfileAllows() {
		server.respondWith(200, "{\"end_entity_profile_name\":\"Server EEP\",\"available_cas\":[\"ServerCA\",\"SubCA\"],"
				+ "\"available_certificate_profiles\":[\"SERVER\"],\"subject_distinguished_name_fields\":[\"CN\",\"O\"],"
				+ "\"subject_alternative_name_fields\":[]}");
		try (LogCapture log = new LogCapture(EndEntityProfileInfoCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new EndEntityProfileInfoCommand(), "--name", "Server EEP"));
			final String output = log.getOutput();
			assertTrue(output.contains("Available CAs: ServerCA, SubCA"), output);
			assertTrue(output.contains("Available certificate profiles: SERVER"), output);
			assertTrue(output.contains("Subject DN fields: CN, O"), output);
			assertTrue(output.contains("Subject alternative name fields: -"), output);
		}
		assertEquals(V2 + "/profile/Server%20EEP", server.getLastRawPath());
	}

	@Test
	public void profileSkipsNullsInTheLists() {
		server.respondWith(200, "{\"end_entity_profile_name\":\"ServerEEP\",\"available_cas\":[\"ServerCA\",null],"
				+ "\"available_certificate_profiles\":[null]}");
		try (LogCapture log = new LogCapture(EndEntityProfileInfoCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new EndEntityProfileInfoCommand(), "--name", "ServerEEP"));
			assertTrue(log.getOutput().contains("Available CAs: ServerCA"), log.getOutput());
			assertFalse(log.getOutput().contains("null"), log.getOutput());
			assertTrue(log.getOutput().contains("Available certificate profiles: -"), log.getOutput());
		}
	}

	@Test
	public void profileOfAnUnknownProfileIsAFunctionalFailure() {
		server.respondWith(404, "{\"error_code\":404,\"error_message\":\"End entity profile not found.\"}");
		assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new EndEntityProfileInfoCommand(), "--name", "Nope"));
	}

	@Test
	public void profileWithJsonPrintsTheRawResponse() {
		final String body = "{\"end_entity_profile_name\":\"ServerEEP\"}";
		server.respondWith(200, body);
		try (LogCapture log = new LogCapture(EndEntityProfileInfoCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new EndEntityProfileInfoCommand(), "--name", "ServerEEP", "--json"));
			assertEquals(body, log.getOutput().trim());
		}
	}
}
