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

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Deletes ACME accounts, with their orders, authorizations and challenges, through /v1/acme/deleteaccounts. This
 * resource is only built in EJBCA Enterprise.
 */
public class DeleteAcmeAccountsCommand extends ErceRestCommandBase {

	private static final Logger log = Logger.getLogger(DeleteAcmeAccountsCommand.class);

	private static final String MAIN_COMMAND = "acme";

	private static final String ACCOUNT_IDS_ARG = "--accountids";
	private static final String NOT_USED_SINCE_ARG = "--notusedsince";
	private static final String MAX_ARG = "--max";
	private static final String DRY_RUN_ARG = "--dryrun";

	/** EJBCA deletes at most this many accounts per request, and silently lowers a larger maximum to it. */
	private static final int MAX_ACCOUNTS = 1000;
	private static final int INTERNAL_SERVER_ERROR = 500;

	{
		registerOptionalArgument(ACCOUNT_IDS_ARG, "id1,id2,...", "Comma-separated IDs of the ACME accounts to delete.");
		registerOptionalArgument(NOT_USED_SINCE_ARG, "date",
				"Delete accounts not used since this ISO 8601 date and time, for example 2026-06-15T00:00:00Z. "
						+ "It can not be in the future.");
		registerOptionalArgument(MAX_ARG, "n",
				"The most accounts to delete, 1 to " + MAX_ACCOUNTS + ". Default: " + MAX_ACCOUNTS + ".");
		registerFlag(DRY_RUN_ARG, "Set this flag to list the accounts that would be deleted, and delete nothing.");
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final Set<String> accountIds = new LinkedHashSet<>();
		final String accountIdList = parameters.get(ACCOUNT_IDS_ARG);
		if (accountIdList != null) {
			for (final String accountId : accountIdList.split(",")) {
				if (!accountId.isBlank()) {
					accountIds.add(accountId.trim());
				}
			}
			if (accountIds.isEmpty()) {
				log.error(ACCOUNT_IDS_ARG + " must name at least one account ID.");
				return CommandResult.CLI_FAILURE;
			}
		}
		final String notUsedSince = parameters.get(NOT_USED_SINCE_ARG);
		if (notUsedSince != null && StringUtils.isBlank(notUsedSince)) {
			log.error(NOT_USED_SINCE_ARG + " can not be blank.");
			return CommandResult.CLI_FAILURE;
		}
		if (accountIds.isEmpty() && notUsedSince == null) {
			log.error("Give " + ACCOUNT_IDS_ARG + ", " + NOT_USED_SINCE_ARG + ", or both.");
			return CommandResult.CLI_FAILURE;
		}
		final Integer max = readMax(parameters);
		if (max == null) {
			return CommandResult.CLI_FAILURE;
		}
		if (accountIds.size() > max) {
			// EJBCA would delete the first ones and leave the rest without a word
			log.error(accountIds.size() + " account IDs were given, more than " + MAX_ARG + " " + max + ".");
			return CommandResult.CLI_FAILURE;
		}
		final boolean dryRun = parameters.containsKey(DRY_RUN_ARG);

		final JsonObject request = new JsonObject();
		// EJBCA reads account_ids without a null check, so it is sent even when it is empty
		final JsonArray ids = new JsonArray();
		accountIds.forEach(ids::add);
		request.add("account_ids", ids);
		request.addProperty("dry_run", dryRun);
		// Verbose, so that the response lists the account IDs
		request.addProperty("verbose", true);
		request.addProperty("max_accounts", max);
		if (notUsedSince != null) {
			request.addProperty("not_used_since", notUsedSince.trim());
		}

		final RestResponse response;
		try {
			response = post("/v1/acme/deleteaccounts", request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			final CommandResult result = reportFailure(response);
			if (response.getStatusCode() == INTERNAL_SERVER_ERROR && notUsedSince != null) {
				log.error("EJBCA's query for unused accounts fails on some databases, such as MariaDB. Use "
						+ ACCOUNT_IDS_ARG + " instead.");
			}
			return result;
		}
		if (isJsonOutput()) {
			log.info(response.getBody());
			return CommandResult.SUCCESS;
		}
		try {
			printResult(response.getBodyAsJsonObject(), dryRun);
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | NumberFormatException e) {
			log.error("Could not read the response: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	/** @return the value of {@value #MAX_ARG}, or null if it is not an integer from 1 to {@value #MAX_ACCOUNTS} */
	private Integer readMax(final ParameterContainer parameters) {
		final String value = parameters.get(MAX_ARG);
		if (value == null) {
			return MAX_ACCOUNTS;
		}
		try {
			final int max = Integer.parseInt(value.trim());
			if (max >= 1 && max <= MAX_ACCOUNTS) {
				return max;
			}
		} catch (NumberFormatException e) {
			// Reported below
		}
		log.error(MAX_ARG + " must be an integer from 1 to " + MAX_ACCOUNTS + ", but was '" + value + "'.");
		return null;
	}

	private static void printResult(final JsonObject result, final boolean dryRun) {
		final List<String> toDelete = getStrings(result, "accounts_to_delete_list");
		final long toDeleteCount = getCount(result, "accounts_to_delete", toDelete);
		if (dryRun) {
			log.info("Dry run: " + toDeleteCount + " ACME accounts would be deleted.");
			toDelete.forEach(log::info);
			return;
		}
		final List<String> deleted = getStrings(result, "accounts_deleted_list");
		log.info(getCount(result, "accounts_deleted", deleted) + " of " + toDeleteCount + " ACME accounts deleted.");
		deleted.forEach(log::info);
		final List<String> notFound = new ArrayList<>(toDelete);
		notFound.removeAll(deleted);
		if (!notFound.isEmpty()) {
			// EJBCA answers 200 for an ID it does not know: no such account is what was asked for
			log.info("Not found: " + String.join(", ", notFound));
		}
	}

	/** @return the count EJBCA sent, or the size of its list if the count is missing */
	private static long getCount(final JsonObject json, final String memberName, final List<String> list) {
		final Long count = JsonUtil.getLong(json, memberName);
		return count == null ? list.size() : count;
	}

	private static List<String> getStrings(final JsonObject json, final String memberName) {
		final List<String> strings = new ArrayList<>();
		final JsonElement element = json.get(memberName);
		if (element != null && element.isJsonArray()) {
			element.getAsJsonArray().forEach(item -> strings.add(item.getAsString()));
		}
		return strings;
	}

	@Override
	public String getMainCommand() {
		return "deleteaccounts";
	}

	@Override
	public String[] getCommandPath() {
		return new String[] { MAIN_COMMAND };
	}

	@Override
	public String getCommandDescription() {
		return "Delete ACME accounts, with their orders, authorizations and challenges.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Accounts are chosen by " + ACCOUNT_IDS_ARG + " first, then by "
				+ NOT_USED_SINCE_ARG + ", up to " + MAX_ARG + " in all. They are deleted at once, without "
				+ "confirmation, and can not be restored, so run with " + DRY_RUN_ARG + " first. A dry run lists the "
				+ "IDs given with " + ACCOUNT_IDS_ARG + " without checking that they exist; after a deletion, IDs "
				+ "that were not found are listed as such. EJBCA's query for " + NOT_USED_SINCE_ARG + " fails on some "
				+ "databases, such as MariaDB. Requires EJBCA Enterprise: EJBCA Community Edition answers HTTP status "
				+ "404.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
