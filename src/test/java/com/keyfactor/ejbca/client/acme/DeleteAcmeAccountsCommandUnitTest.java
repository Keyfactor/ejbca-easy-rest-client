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
package com.keyfactor.ejbca.client.acme;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;

import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.LogCapture;
import com.keyfactor.ejbca.client.certificate.CertificateCommandUnitTestBase;

/**
 * Tests <code>acme deleteaccounts</code> against a local HTTPS server.
 */
public class DeleteAcmeAccountsCommandUnitTest extends CertificateCommandUnitTestBase {

	private static final String PATH = "/ejbca/ejbca-rest-api/v1/acme/deleteaccounts";
	private static final Set<String> MEMBERS = Set.of("account_ids", "dry_run", "verbose", "max_accounts");

	private static JsonArray array(final String... values) {
		final JsonArray array = new JsonArray();
		for (final String value : values) {
			array.add(value);
		}
		return array;
	}

	private static String response(final boolean dryRun, final JsonArray toDelete, final JsonArray deleted) {
		final JsonObject response = new JsonObject();
		response.addProperty("dry_run", dryRun);
		response.addProperty("verbose", true);
		response.addProperty("max_accounts", 1000);
		response.addProperty("accounts_to_delete", toDelete.size());
		response.add("accounts_to_delete_list", toDelete);
		response.addProperty("accounts_deleted", deleted == null ? 0 : deleted.size());
		if (deleted != null) {
			response.add("accounts_deleted_list", deleted);
		}
		response.addProperty("duration", 0);
		return response.toString();
	}

	private static void assertRejectedLocally(final String expectedError, final String... arguments) {
		final int requests = server.getRequestCount();
		try (LogCapture log = new LogCapture(DeleteAcmeAccountsCommand.class)) {
			assertEquals(CommandResult.CLI_FAILURE, run(new DeleteAcmeAccountsCommand(), arguments));
			assertTrue(log.getOutput().contains(expectedError), log.getOutput());
		}
		assertEquals(requests, server.getRequestCount());
	}

	@Test
	public void idsOnlySendsTheIdsAndTheAlwaysSentMembers() {
		server.respondWith(200, response(false, array("a1", "b2"), array("a1", "b2")));
		assertEquals(CommandResult.SUCCESS,
				run(new DeleteAcmeAccountsCommand(), "--accountids", "a1, b2,,a1"));
		assertEquals("POST", server.getLastMethod());
		assertEquals(PATH, server.getLastRawPath());
		assertTrue(server.getLastContentType().startsWith("application/json"), server.getLastContentType());
		final JsonObject body = lastRequest();
		assertEquals(MEMBERS, body.keySet());
		assertEquals(array("a1", "b2"), body.get("account_ids"));
		assertFalse(body.get("dry_run").getAsBoolean());
		assertTrue(body.get("verbose").getAsBoolean());
		assertEquals(1000, body.get("max_accounts").getAsInt());
	}

	@Test
	public void dateOnlySendsAnEmptyIdList() {
		server.respondWith(200, response(true, array(), null));
		assertEquals(CommandResult.SUCCESS, run(new DeleteAcmeAccountsCommand(), "--notusedsince",
				"2026-06-15T00:00:00Z", "--dryrun", "--max", "10"));
		final JsonObject body = lastRequest();
		assertEquals(Set.of("account_ids", "dry_run", "verbose", "max_accounts", "not_used_since"), body.keySet());
		assertEquals(new JsonArray(), body.get("account_ids"));
		assertTrue(body.get("dry_run").getAsBoolean());
		assertEquals(10, body.get("max_accounts").getAsInt());
		assertEquals("2026-06-15T00:00:00Z", body.get("not_used_since").getAsString());
	}

	@Test
	public void idsAndDateAreSentTogether() {
		server.respondWith(200, response(false, array("a1"), array("a1")));
		assertEquals(CommandResult.SUCCESS, run(new DeleteAcmeAccountsCommand(), "--accountids", "a1",
				"--notusedsince", "2026-06-15T00:00:00Z"));
		final JsonObject body = lastRequest();
		assertEquals(array("a1"), body.get("account_ids"));
		assertEquals("2026-06-15T00:00:00Z", body.get("not_used_since").getAsString());
	}

	@Test
	public void dryRunListsTheAccounts() {
		server.respondWith(200, response(true, array("a1", "b2"), null));
		try (LogCapture log = new LogCapture(DeleteAcmeAccountsCommand.class)) {
			assertEquals(CommandResult.SUCCESS,
					run(new DeleteAcmeAccountsCommand(), "--accountids", "a1,b2", "--dryrun"));
			assertTrue(log.getOutput().contains("Dry run: 2 ACME accounts would be deleted."), log.getOutput());
			assertTrue(log.getOutput().contains("a1"), log.getOutput());
			assertTrue(log.getOutput().contains("b2"), log.getOutput());
		}
	}

	@Test
	public void deletionListsDeletedAndNotFoundAccounts() {
		server.respondWith(200, response(false, array("a1", "b2", "c3"), array("a1", "c3")));
		try (LogCapture log = new LogCapture(DeleteAcmeAccountsCommand.class)) {
			assertEquals(CommandResult.SUCCESS,
					run(new DeleteAcmeAccountsCommand(), "--accountids", "a1,b2,c3"));
			assertTrue(log.getOutput().contains("2 of 3 ACME accounts deleted."), log.getOutput());
			assertTrue(log.getOutput().contains("Not found: b2"), log.getOutput());
		}
	}

	@Test
	public void deletionWithEveryAccountFoundListsNoneAsNotFound() {
		server.respondWith(200, response(false, array("a1"), array("a1")));
		try (LogCapture log = new LogCapture(DeleteAcmeAccountsCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new DeleteAcmeAccountsCommand(), "--accountids", "a1"));
			assertFalse(log.getOutput().contains("Not found"), log.getOutput());
		}
	}

	@Test
	public void missingCountsAreTakenFromTheLists() {
		final JsonObject response = new JsonObject();
		response.add("accounts_to_delete_list", array("a1", "b2"));
		response.add("accounts_deleted_list", array("a1"));
		server.respondWith(200, response.toString());
		try (LogCapture log = new LogCapture(DeleteAcmeAccountsCommand.class)) {
			assertEquals(CommandResult.SUCCESS, run(new DeleteAcmeAccountsCommand(), "--accountids", "a1,b2"));
			assertTrue(log.getOutput().contains("1 of 2 ACME accounts deleted."), log.getOutput());
			assertFalse(log.getOutput().contains("null"), log.getOutput());
		}
	}

	@Test
	public void jsonPrintsTheResponse() {
		server.respondWith(200, response(true, array("a1"), null));
		try (LogCapture log = new LogCapture(DeleteAcmeAccountsCommand.class)) {
			assertEquals(CommandResult.SUCCESS,
					run(new DeleteAcmeAccountsCommand(), "--accountids", "a1", "--dryrun", "--json"));
			assertTrue(log.getOutput().contains("\"accounts_to_delete_list\""), log.getOutput());
		}
	}

	@Test
	public void withoutIdsAndDateIsRejectedLocally() {
		assertRejectedLocally("Give --accountids, --notusedsince, or both.", "--dryrun");
	}

	@Test
	public void emptyIdListIsRejectedLocally() {
		assertRejectedLocally("--accountids must name at least one account ID", "--accountids", " , ");
	}

	@Test
	public void maxOutOfRangeIsRejectedLocally() {
		for (final String max : new String[] { "0", "1001", "ten" }) {
			assertRejectedLocally("--max must be an integer from 1 to 1000", "--accountids", "a1", "--max", max);
		}
	}

	@Test
	public void moreIdsThanMaxIsRejectedLocally() {
		assertRejectedLocally("3 account IDs were given, more than --max 2", "--accountids", "a1,b2,c3", "--max",
				"2");
	}

	@Test
	public void badRequestFailsWithEjbcasMessage() {
		server.respondWith(400, "{\"error_code\":400,\"error_message\":\"Date in the future: '2099-01-01T00:00:00Z'.\"}");
		try (LogCapture log = new LogCapture(DeleteAcmeAccountsCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new DeleteAcmeAccountsCommand(), "--notusedsince", "2099-01-01T00:00:00Z"));
			assertTrue(log.getOutput().contains("Date in the future"), log.getOutput());
		}
	}

	@Test
	public void serverErrorWithDateHintsAtTheDatabase() {
		server.respondWith(500, "{\"error_code\":500,\"error_message\":\"General failure.\"}");
		try (LogCapture log = new LogCapture(DeleteAcmeAccountsCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE,
					run(new DeleteAcmeAccountsCommand(), "--notusedsince", "2026-06-15T00:00:00Z"));
			assertTrue(log.getOutput().contains("such as MariaDB"), log.getOutput());
		}
	}

	@Test
	public void serverErrorWithIdsOnlyGivesNoDatabaseHint() {
		server.respondWith(500, "{\"error_code\":500,\"error_message\":\"An error occured: boom\"}");
		try (LogCapture log = new LogCapture(DeleteAcmeAccountsCommand.class)) {
			assertEquals(CommandResult.FUNCTIONAL_FAILURE, run(new DeleteAcmeAccountsCommand(), "--accountids", "a1"));
			assertTrue(log.getOutput().contains("An error occured: boom"), log.getOutput());
			assertFalse(log.getOutput().contains("MariaDB"), log.getOutput());
		}
	}
}
