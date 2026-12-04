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
package com.keyfactor.ejbca.client.approval;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.function.Supplier;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.LogCapture;
import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;

/**
 * Tests the <code>approval</code> commands against a local HTTPS server.
 */
public class ApprovalCommandsUnitTest extends CertificateCommandUnitTestBase {

	private static final String API = "/ejbca/ejbca-rest-api/v1/approval";

	/** A search response in the form EJBCA sends it: snake_case names and ISO 8601 dates. */
	private static final String SEARCH_RESPONSE = "{\"approvals\":[{\"request_id\":1234,"
			+ "\"request_date\":\"2026-12-01T10:00:00+01:00\",\"expiration_date\":\"2026-12-08T10:00:00+01:00\","
			+ "\"request_type\":\"Add End Entity\",\"requested_by\":\"RA Admin\",\"can_be_approved_by_me\":true,"
			+ "\"status\":\"PENDING\"}],\"more_results_available\":true}";

	/** A get response for a partitioned profile, with one performed step and a next step asking for a property. */
	private static final String GET_RESPONSE = "{\"request_id\":\"1234\",\"request_type\":\"Add End Entity\","
			+ "\"request_date\":\"2026-12-01 10:00:00+01:00\",\"expiration_date\":\"2026-12-08 10:00:00+01:00\","
			+ "\"end_entity_name\":\"server01\",\"status\":\"PENDING\",\"total_steps\":2,"
			+ "\"performed_steps\":[{\"step_number\":1,\"partition_list\":[{\"name\":\"Security\","
			+ "\"partition_identifier\":111,\"approval_action\":\"APPROVED\",\"approval_date\":\"2026-12-01 11:00:00+01:00\","
			+ "\"approval_admin\":\"CN=First Approver\",\"approval_comment\":\"Looks fine\"}]}],"
			+ "\"next_step\":{\"step_number\":2,\"partition_list\":[{\"name\":\"Legal\",\"partition_identifier\":222,"
			+ "\"approval_action\":\"PENDING\",\"property_list\":[{\"label\":\"Checked contract\",\"value\":\"\","
			+ "\"type\":\"RadioButton\",\"possible_values\":[\"Yes\",\"No\"]}]}]},"
			+ "\"certificate_profile_name\":\"SERVER\",\"end_entity_profile_name\":\"ServerEEP\","
			+ "\"subject_dn\":\"CN=server01.example.com\",\"ca_name\":\"ServerCA\"}";

	private static final String NOT_FOUND = "{\"error_code\":404,\"error_message\":\"Approval request with ID '999' "
			+ "not found, or user not authorized to view.\"}";

	// search

	@Test
	public void searchSendsSnakeCaseCriteria() {
		server.respondWith(200, "{\"approvals\":[],\"more_results_available\":false}");
		assertEquals(CommandResult.SUCCESS, run(new SearchApprovalsCommand(), "--waiting", "--processed", "--expired",
				"--createdafter", "2026-11-01", "--createdbefore", "2026-11-30", "--subjectdn", "CN=server01.example.com",
				"--email", "admin@example.com", "--maxresults", "10", "--page", "2"));
		assertEquals("POST", server.getLastMethod());
		assertEquals(API + "/search", server.getLastRawPath());
		final JsonObject request = lastRequest();
		assertTrue(request.get("searching_waiting").getAsBoolean());
		assertTrue(request.get("searching_processed").getAsBoolean());
		assertTrue(request.get("searching_expired").getAsBoolean());
		assertEquals("2026-11-01", request.get("created_on_or_after").getAsString());
		assertEquals("2026-11-30", request.get("created_on_or_before").getAsString());
		assertEquals("CN=server01.example.com", request.get("subject_dn").getAsString());
		assertEquals("admin@example.com", request.get("email").getAsString());
		assertEquals(10, request.get("max_number_of_results").getAsInt());
		assertEquals(2, request.get("current_page").getAsInt());
		assertFalse(request.has("days_requests_expire_in"));
	}

	@Test
	public void searchLeavesOutOptionsThatWereNotGiven() {
		server.respondWith(200, "{\"approvals\":[],\"more_results_available\":false}");
		assertEquals(CommandResult.SUCCESS, run(new SearchApprovalsCommand(), "--waiting"));
		assertEquals("{\"searching_waiting\":true}", lastRequest().toString());
	}

	@Test
	public void searchSendsExpiresInAsString() {
		server.respondWith(200, "{\"approvals\":[],\"more_results_available\":false}");
		assertEquals(CommandResult.SUCCESS, run(new SearchApprovalsCommand(), "--expiresin", "7"));
		final JsonObject request = lastRequest();
		assertTrue(request.get("days_requests_expire_in").getAsJsonPrimitive().isString());
		assertEquals("7", request.get("days_requests_expire_in").getAsString());
	}

	@ParameterizedTest
	@ValueSource(strings = { "--createdafter", "--subjectdn", "--email" })
	public void searchWithOnlyNarrowingCriteriaIsRejectedWithoutARequest(final String argument) {
		// Found in QA: EJBCA accepts such a search, but its result is always empty
		final String value = "--createdafter".equals(argument) ? "2026-12-01"
				: "--email".equals(argument) ? "admin@example.com" : "CN=server01";
		final int requests = server.getRequestCount();
		try (LogCapture log = new LogCapture(SearchApprovalsCommand.class)) {
			assertEquals(CommandResult.CLI_FAILURE, run(new SearchApprovalsCommand(), argument, value));
			assertTrue(log.getOutput().contains("Give at least one of --waiting, --processed, --expired or --expiresin"),
					log.getOutput());
		}
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void searchWarnsThatExpiresInOverridesTheStatusFlags() {
		server.respondWith(200, "{\"approvals\":[],\"more_results_available\":false}");
		try (LogCapture log = new LogCapture(SearchApprovalsCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new SearchApprovalsCommand(), "--expiresin", "0", "--processed"));
			assertTrue(log.getOutput().contains("EJBCA ignores --processed and --expired"), log.getOutput());
		}
	}

	@Test
	public void searchWithJsonPrintsOnlyTheJsonEvenWhenExpiresInOverridesTheStatusFlags() {
		final String body = "{\"approvals\":[],\"more_results_available\":false}";
		server.respondWith(200, body);
		try (LogCapture log = new LogCapture(SearchApprovalsCommand.class)) {
			assertEquals(CommandResult.SUCCESS,
					run(new SearchApprovalsCommand(), "--expiresin", "0", "--processed", "--json"));
			assertEquals(body, log.getOutput().trim());
		}
	}

	@Test
	public void searchWithoutCriteriaIsRejectedWithoutARequest() {
		final int requests = server.getRequestCount();
		try (LogCapture log = new LogCapture(SearchApprovalsCommand.class)) {
			assertEquals(CommandResult.CLI_FAILURE, run(new SearchApprovalsCommand(), "--maxresults", "10", "--page", "1"));
			assertTrue(log.getOutput().contains("Give at least one of --waiting, --processed, --expired or --expiresin"),
					log.getOutput());
		}
		assertEquals(requests, server.getRequestCount());
	}

	@ParameterizedTest
	@ValueSource(strings = { "2026-13-01", "2026-02-30", "01/12/2026", "yesterday" })
	public void searchWithBadDateIsRejectedWithoutARequest(final String date) {
		assertRejectedWithoutRequest(SearchApprovalsCommand::new, "--waiting", "--createdafter", date);
	}

	@ParameterizedTest
	@ValueSource(strings = { "2026-12-01", "2026-12-02" })
	public void searchWithDateRangeThatIsNotIncreasingIsRejectedWithoutARequest(final String createdBefore) {
		// EJBCA rejects a range where both days are the same, as well as a reversed one
		assertRejectedWithoutRequest(SearchApprovalsCommand::new, "--waiting", "--createdafter", "2026-12-02",
				"--createdbefore", createdBefore);
	}

	@Test
	public void searchWithNegativePageIsRejectedWithoutARequest() {
		assertRejectedWithoutRequest(SearchApprovalsCommand::new, "--waiting", "--page", "-1");
	}

	@Test
	public void searchWithNegativeExpiresInIsRejectedWithoutARequest() {
		assertRejectedWithoutRequest(SearchApprovalsCommand::new, "--expiresin", "-1");
	}

	@ParameterizedTest
	@ValueSource(strings = { "0", "-5", "ten" })
	public void searchWithMaxResultsBelowOneIsRejectedWithoutARequest(final String maxResults) {
		assertRejectedWithoutRequest(SearchApprovalsCommand::new, "--waiting", "--maxresults", maxResults);
	}

	@Test
	public void searchPrintsOneRowPerRequestAndTheNextPage() {
		server.respondWith(200, SEARCH_RESPONSE);
		try (LogCapture log = new LogCapture(SearchApprovalsCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new SearchApprovalsCommand(), "--waiting", "--page", "3"));
			final String output = log.getOutput();
			assertTrue(output.contains("ID 1234  Add End Entity  PENDING  requested by RA Admin on "
					+ "2026-12-01T10:00:00+01:00  expires 2026-12-08T10:00:00+01:00  you can approve"), output);
			assertTrue(output.contains("1 approval request(s) found on page 3."), output);
			assertTrue(output.contains("There may be more. Run again with --page 4"), output);
		}
	}

	@Test
	public void searchWithoutMoreResultsPrintsNoNextPage() {
		server.respondWith(200, "{\"approvals\":[],\"more_results_available\":false}");
		try (LogCapture log = new LogCapture(SearchApprovalsCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new SearchApprovalsCommand(), "--waiting"));
			assertTrue(log.getOutput().contains("0 approval request(s) found on page 0."), log.getOutput());
			assertFalse(log.getOutput().contains("--page"), log.getOutput());
		}
	}

	@Test
	public void searchFailureGivesNonZeroExitWithEjbcasMessage() {
		server.respondWith(400, "{\"error_code\":400,\"error_message\":\"Invalid email format\"}");
		try (LogCapture log = new LogCapture(SearchApprovalsCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new SearchApprovalsCommand(), "--waiting", "--email",
					"not-an-email"));
			assertTrue(log.getOutput().contains("Invalid email format"), log.getOutput());
		}
	}

	// get

	@Test
	public void getUsesTheRequestPath() {
		server.respondWith(200, GET_RESPONSE);
		assertEquals(CommandResult.SUCCESS, run(new GetApprovalCommand(), "--requestid", "1234"));
		assertEquals("GET", server.getLastMethod());
		assertEquals(API + "/1234", server.getLastRawPath());
	}

	@Test
	public void getPrintsTheRequestAndItsSteps() {
		server.respondWith(200, GET_RESPONSE);
		try (LogCapture log = new LogCapture(GetApprovalCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new GetApprovalCommand(), "--requestid", "1234"));
			final String output = log.getOutput();
			assertTrue(output.contains("Request ID: 1234"), output);
			assertTrue(output.contains("Type: Add End Entity"), output);
			assertTrue(output.contains("Status: PENDING"), output);
			assertTrue(output.contains("End entity: server01"), output);
			assertTrue(output.contains("Certificate profile: SERVER"), output);
			assertTrue(output.contains("Subject DN: CN=server01.example.com"), output);
			// Fields EJBCA did not send are left out
			assertFalse(output.contains("Revocation reason"), output);
			assertTrue(output.contains("Approval steps: 1 of 2 performed"), output);
			assertTrue(output.contains("Partition 111 (Security): APPROVED by CN=First Approver on "
					+ "2026-12-01 11:00:00+01:00, comment: Looks fine"), output);
			assertTrue(output.contains("Next step: step 2"), output);
			assertTrue(output.contains("Partition 222 (Legal): PENDING"), output);
			assertTrue(output.contains("Property 'Checked contract' (RadioButton): -, possible values: Yes, No"), output);
		}
	}

	@Test
	public void getLeavesOutTheZeroIdentifierOfPartitionsWithoutProperties() {
		// EJBCA only fills in partition_identifier (and name) for a partition with properties
		server.respondWith(200, "{\"request_id\":\"77\",\"status\":\"PENDING\",\"total_steps\":1,\"performed_steps\":[{"
				+ "\"step_number\":1,\"partition_list\":[{\"partition_identifier\":0,\"approval_action\":\"APPROVED\","
				+ "\"approval_admin\":\"CN=First Approver\"}]}]}");
		try (LogCapture log = new LogCapture(GetApprovalCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new GetApprovalCommand(), "--requestid", "77"));
			final String output = log.getOutput();
			assertTrue(output.contains("  Partition: APPROVED by CN=First Approver"), output);
			assertFalse(output.contains("Partition 0"), output);
		}
	}

	@Test
	public void getPrintsAccumulativeApprovals() {
		server.respondWith(200, "{\"request_id\":\"55\",\"status\":\"PENDING\",\"total_steps\":1,\"performed_steps\":[],"
				+ "\"next_step\":{\"step_number\":1,\"approval_list\":[{\"approval_action\":\"PENDING\","
				+ "\"remaining_approvals\":2,\"can_approve\":true}]}}");
		try (LogCapture log = new LogCapture(GetApprovalCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new GetApprovalCommand(), "--requestid", "55"));
			assertTrue(log.getOutput().contains("PENDING, 2 approval(s) remaining, your roles may approve"), log.getOutput());
		}
	}

	@Test
	public void getWithJsonPrintsTheRawResponse() {
		server.respondWith(200, GET_RESPONSE);
		try (LogCapture log = new LogCapture(GetApprovalCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new GetApprovalCommand(), "--requestid", "1234", "--json"));
			assertEquals(GET_RESPONSE, log.getOutput().trim());
		}
	}

	@Test
	public void getOfMissingRequestGivesNonZeroExitWithEjbcasMessage() {
		server.respondWith(404, NOT_FOUND);
		try (LogCapture log = new LogCapture(GetApprovalCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new GetApprovalCommand(), "--requestid", "999"));
			assertTrue(log.getOutput().contains("not found, or user not authorized to view."), log.getOutput());
		}
	}

	// status

	@Test
	public void statusUsesTheStatusPathAndPrintsTheStatus() {
		server.respondWith(200, "{\"request_id\":1234,\"status\":\"APPROVED\"}");
		try (LogCapture log = new LogCapture(ApprovalStatusCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ApprovalStatusCommand(), "--requestid", "1234"));
			assertEquals("GET", server.getLastMethod());
			assertEquals(API + "/1234/status", server.getLastRawPath());
			assertTrue(log.getOutput().contains("Approval request 1234: APPROVED"), log.getOutput());
		}
	}

	@Test
	public void statusSucceedsWhateverTheStatusIs() {
		server.respondWith(200, "{\"request_id\":1234,\"status\":\"REJECTED\"}");
		assertEquals(CommandResult.SUCCESS, run(new ApprovalStatusCommand(), "--requestid", "1234"));
	}

	@Test
	public void statusWithJsonPrintsTheRawResponse() {
		final String body = "{\"request_id\":1234,\"status\":\"EXECUTED\"}";
		server.respondWith(200, body);
		try (LogCapture log = new LogCapture(ApprovalStatusCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ApprovalStatusCommand(), "--requestid", "1234", "--json"));
			assertEquals(body, log.getOutput().trim());
		}
	}

	@Test
	public void statusOfMissingRequestGivesNonZeroExitWithEjbcasMessage() {
		server.respondWith(404, NOT_FOUND);
		try (LogCapture log = new LogCapture(ApprovalStatusCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new ApprovalStatusCommand(), "--requestid", "999"));
			assertTrue(log.getOutput().contains("not found, or user not authorized to view."), log.getOutput());
		}
	}

	// process

	@Test
	public void processApproveSendsApproveTrueAndComment() {
		server.respondWith(200, "{\"request_id\":\"1234\",\"request_type\":\"Add End Entity\",\"status\":\"EXECUTED\"}");
		try (LogCapture log = new LogCapture(ProcessApprovalCommand.class)) {
			assertEquals(CommandResult.SUCCESS,
					run(new ProcessApprovalCommand(), "--requestid", "1234", "--approve", "--comment", "Checked"));
			assertEquals("POST", server.getLastMethod());
			assertEquals(API + "/1234/process", server.getLastRawPath());
			assertEquals("{\"approve\":true,\"comment\":\"Checked\"}", lastRequest().toString());
			final String output = log.getOutput();
			assertTrue(output.contains("Your approval of approval request 1234 was recorded. Status: EXECUTED"), output);
			assertTrue(output.contains("certificate finalize --requestid 1234"), output);
			assertTrue(output.contains("If it was made with 'endentity add' or 'endentity edit', EJBCA has made the change"), output);
		}
	}

	@ParameterizedTest
	@ValueSource(strings = { "Add End Entity:APPROVED", "Edit End Entity:EXECUTED", "Key Recovery:APPROVED" })
	public void processThatCanBeFinalizedSaysSo(final String typeAndStatus) {
		final String[] parts = typeAndStatus.split(":");
		server.respondWith(200, "{\"request_id\":\"1234\",\"request_type\":\"" + parts[0] + "\",\"status\":\"" + parts[1]
				+ "\"}");
		try (LogCapture log = new LogCapture(ProcessApprovalCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ProcessApprovalCommand(), "--requestid", "1234", "--approve"));
			assertTrue(log.getOutput().contains("certificate finalize --requestid 1234"), log.getOutput());
		}
	}

	@ParameterizedTest
	@ValueSource(strings = { "Revoke Certificate:EXECUTED", "Add End Entity:PENDING" })
	public void processThatCanNotBeFinalizedSaysNothingAboutFinalize(final String typeAndStatus) {
		final String[] parts = typeAndStatus.split(":");
		server.respondWith(200, "{\"request_id\":\"1234\",\"request_type\":\"" + parts[0] + "\",\"status\":\"" + parts[1]
				+ "\"}");
		try (LogCapture log = new LogCapture(ProcessApprovalCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ProcessApprovalCommand(), "--requestid", "1234", "--approve"));
			assertFalse(log.getOutput().contains("finalize"), log.getOutput());
		}
	}

	@Test
	public void processRejectSendsApproveFalseWithoutComment() {
		server.respondWith(200, "{\"request_id\":\"1234\",\"request_type\":\"Add End Entity\",\"status\":\"REJECTED\"}");
		try (LogCapture log = new LogCapture(ProcessApprovalCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ProcessApprovalCommand(), "--requestid", "1234", "--reject"));
			assertEquals("{\"approve\":false}", lastRequest().toString());
			assertTrue(log.getOutput().contains("Your rejection of approval request 1234 was recorded. Status: REJECTED"),
					log.getOutput());
			assertFalse(log.getOutput().contains("finalize"), log.getOutput());
		}
	}

	@Test
	public void processThatNeedsMoreApprovalsSaysHowToSeeTheNextStep() {
		server.respondWith(200, "{\"request_id\":\"1234\",\"request_type\":\"Add End Entity\",\"status\":\"PENDING\"}");
		try (LogCapture log = new LogCapture(ProcessApprovalCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new ProcessApprovalCommand(), "--requestid", "1234", "--approve"));
			assertTrue(log.getOutput().contains("approval get --requestid 1234"), log.getOutput());
		}
	}

	@Test
	public void processWithBothOrNeitherDecisionIsRejectedWithoutARequest() {
		assertRejectedWithoutRequest(ProcessApprovalCommand::new, "--requestid", "1234", "--approve", "--reject");
		assertRejectedWithoutRequest(ProcessApprovalCommand::new, "--requestid", "1234");
	}

	@Test
	public void processSendsThePartitionsFile() throws Exception {
		final String partitions = "[{\"partition_identifier\":222,\"property_list\":[{\"label\":\"Checked contract\","
				+ "\"value\":\"Yes\"}]}]";
		final String file = writeFile("partitions.json", partitions);
		server.respondWith(200, "{\"request_id\":\"1234\",\"status\":\"PENDING\"}");
		assertEquals(CommandResult.SUCCESS,
				run(new ProcessApprovalCommand(), "--requestid", "1234", "--approve", "--partitionsfile", file));
		final JsonObject request = lastRequest();
		assertTrue(request.get("approve").getAsBoolean());
		assertEquals(partitions, request.get("approval_partitions").toString());
	}

	@ParameterizedTest
	@ValueSource(strings = { "{\"partition_identifier\":222}", "[1, 2]", "not json", "" })
	public void processWithPartitionsFileThatIsNotAnArrayOfObjectsIsRejectedWithoutARequest(final String content)
			throws Exception {
		final String file = writeFile("partitions.json", content);
		assertRejectedWithoutRequest(ProcessApprovalCommand::new, "--requestid", "1234", "--approve", "--partitionsfile",
				file);
	}

	@Test
	public void processWithMissingPartitionsFileIsRejectedWithoutARequest() throws Exception {
		assertRejectedWithoutRequest(ProcessApprovalCommand::new, "--requestid", "1234", "--approve", "--partitionsfile",
				newDirectory().resolve("missing.json").toString());
	}

	@Test
	public void processWithTooLargePartitionsFileIsRejectedWithoutARequest() throws Exception {
		final String file = writeFile("partitions.json",
				"[" + " ".repeat((int) ProcessApprovalCommand.MAX_PARTITIONS_FILE_SIZE) + "]");
		assertRejectedWithoutRequest(ProcessApprovalCommand::new, "--requestid", "1234", "--approve", "--partitionsfile",
				file);
	}

	@ParameterizedTest
	@ValueSource(ints = { 403, 409 })
	public void processFailureGivesNonZeroExitWithEjbcasMessage(final int status) {
		final String message = status == 403 ? "You have created this request and cannot approve it"
				: "Approval request cannot be processed. Current status: APPROVED";
		server.respondWith(status, "{\"error_code\":" + status + ",\"error_message\":\"" + message + "\"}");
		try (LogCapture log = new LogCapture(ProcessApprovalCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new ProcessApprovalCommand(), "--requestid", "1234", "--approve"));
			assertTrue(log.getOutput().contains(message), log.getOutput());
			assertFalse(log.getOutput().contains("may still have been stored"), log.getOutput());
		}
	}

	@Test
	public void processFailureWithSeveralPartitionsSaysEarlierOnesMayHaveBeenStored() throws Exception {
		final String file = writeFile("partitions.json",
				"[{\"partition_identifier\":111,\"property_list\":[]},{\"partition_identifier\":999,\"property_list\":[]}]");
		server.respondWith(400, "{\"error_code\":400,\"error_message\":\"Partition 999 not found. Wrong partition "
				+ "identifier or partition already performed.\"}");
		try (LogCapture log = new LogCapture(ProcessApprovalCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new ProcessApprovalCommand(), "--requestid", "1234", "--approve", "--partitionsfile", file));
			final String output = log.getOutput();
			assertTrue(output.contains("Partition 999 not found"), output);
			assertTrue(output.contains("the approval of the partitions before the failing one may already have been "
					+ "stored. Run 'approval get --requestid 1234'"), output);
		}
	}

	@Test
	public void processFailureWithOnePartitionSaysNothingWasStored() throws Exception {
		final String file = writeFile("partitions.json", "[{\"partition_identifier\":999,\"property_list\":[]}]");
		server.respondWith(400, "{\"error_code\":400,\"error_message\":\"Partition 999 not found.\"}");
		try (LogCapture log = new LogCapture(ProcessApprovalCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new ProcessApprovalCommand(), "--requestid", "1234", "--reject", "--partitionsfile", file));
			assertFalse(log.getOutput().contains("may already have been stored"), log.getOutput());
		}
	}

	@Test
	public void processExecutionFailureSaysTheApprovalMayHaveBeenStored() {
		server.respondWith(500, "{\"error_code\":500,\"error_message\":\"Error executing approval request: "
				+ "End entity already exists\"}");
		try (LogCapture log = new LogCapture(ProcessApprovalCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new ProcessApprovalCommand(), "--requestid", "1234", "--approve"));
			final String output = log.getOutput();
			assertTrue(output.contains("Error executing approval request: End entity already exists"), output);
			assertTrue(output.contains("The approval may still have been stored. Run 'approval status --requestid 1234'"),
					output);
		}
	}

	// all four

	@ParameterizedTest
	@ValueSource(strings = { "0", "-1", "abc", "1.5", "99999999999" })
	public void invalidRequestIdIsRejectedWithoutARequest(final String requestId) {
		assertRejectedWithoutRequest(GetApprovalCommand::new, "--requestid", requestId);
		assertRejectedWithoutRequest(ApprovalStatusCommand::new, "--requestid", requestId);
		assertRejectedWithoutRequest(ProcessApprovalCommand::new, "--requestid", requestId, "--approve");
	}

	/** Runs a new command and checks that it fails as a CLI error without sending a request. */
	private static void assertRejectedWithoutRequest(final Supplier<? extends ErceRestCommandBase> command,
			final String... arguments) {
		final int requests = server.getRequestCount();
		assertEquals(CommandResult.CLI_FAILURE, run(command.get(), arguments));
		assertEquals(requests, server.getRequestCount());
	}
}
