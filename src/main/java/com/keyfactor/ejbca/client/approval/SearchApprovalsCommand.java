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

import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.List;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Searches for approval requests through /v1/approval/search.
 */
public class SearchApprovalsCommand extends ApprovalCommandBase {

	private static final Logger log = Logger.getLogger(SearchApprovalsCommand.class);

	private static final String WAITING_ARG = "--waiting";
	private static final String PROCESSED_ARG = "--processed";
	private static final String EXPIRED_ARG = "--expired";
	private static final String CREATED_AFTER_ARG = "--createdafter";
	private static final String CREATED_BEFORE_ARG = "--createdbefore";
	private static final String EXPIRES_IN_ARG = "--expiresin";
	private static final String SUBJECT_DN_ARG = "--subjectdn";
	private static final String EMAIL_ARG = "--email";
	private static final String MAX_RESULTS_ARG = "--maxresults";
	private static final String PAGE_ARG = "--page";

	private static final List<String> FLAGS = List.of(WAITING_ARG, PROCESSED_ARG, EXPIRED_ARG);
	/**
	 * The options that choose which requests EJBCA searches, by status or by expiry. At least one is required: EJBCA
	 * accepts a search without one, but finds nothing (seen in QA against EJBCA 9.10).
	 */
	private static final List<String> SELECTING_CRITERIA = List.of(WAITING_ARG, PROCESSED_ARG, EXPIRED_ARG,
			EXPIRES_IN_ARG);
	/** The options that only narrow down the requests the selecting criteria choose. */
	private static final List<String> NARROWING_CRITERIA = List.of(CREATED_AFTER_ARG, CREATED_BEFORE_ARG, SUBJECT_DN_ARG,
			EMAIL_ARG);

	{
		registerFlag(WAITING_ARG, "Find requests that are waiting for approval.");
		registerFlag(PROCESSED_ARG, "Find requests that have been approved or rejected. Ignored with " + EXPIRES_IN_ARG + ".");
		registerFlag(EXPIRED_ARG, "Find requests that have expired. Ignored with " + EXPIRES_IN_ARG + ".");
		registerOptionalArgument(CREATED_AFTER_ARG, "yyyy-mm-dd", "Find requests created on or after this day.");
		registerOptionalArgument(CREATED_BEFORE_ARG, "yyyy-mm-dd",
				"Find requests created on or before this day. EJBCA requires it to be later than " + CREATED_AFTER_ARG + ".");
		registerOptionalArgument(EXPIRES_IN_ARG, "days",
				"Find requests waiting for your approval that expire within this many days. With this option, EJBCA "
						+ "ignores " + PROCESSED_ARG + " and " + EXPIRED_ARG + ".");
		registerOptionalArgument(SUBJECT_DN_ARG, "Subject DN",
				"Find requests whose subject DN contains this text, for example CN=server01.");
		registerOptionalArgument(EMAIL_ARG, "e-mail",
				"Find requests for this e-mail address. EJBCA requires a whole address.");
		registerOptionalArgument(MAX_RESULTS_ARG, "number", "Maximum number of requests per page.");
		registerOptionalArgument(PAGE_ARG, "number", "Page to show, starting at 0. Default: 0");
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final JsonObject request;
		try {
			request = buildRequest(parameters);
		} catch (InvalidOptionException e) {
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = post(PATH + "/search", request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		if (isJsonOutput()) {
			log.info(response.getBody());
			return CommandResult.SUCCESS;
		}
		try {
			final JsonObject json = response.getBodyAsJsonObject();
			final List<JsonObject> approvals = getObjects(json, "approvals");
			for (final JsonObject approval : approvals) {
				log.info(describe(approval));
			}
			final int page = request.has("current_page") ? request.get("current_page").getAsInt() : 0;
			log.info(approvals.size() + " approval request(s) found on page " + page + ".");
			// EJBCA sets this when there might be more, for example when the page is exactly full
			if (Boolean.TRUE.equals(JsonUtil.getBoolean(json, "more_results_available"))) {
				log.info("There may be more. Run again with " + PAGE_ARG + " " + (page + 1) + " to see the next page.");
			}
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | ClassCastException
				| NumberFormatException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	/**
	 * Builds the search request from the options, with the checks EJBCA makes, so that an invalid search is not sent.
	 *
	 * @throws InvalidOptionException if the options are invalid (the error has been logged)
	 */
	JsonObject buildRequest(final ParameterContainer parameters) throws InvalidOptionException {
		if (SELECTING_CRITERIA.stream().noneMatch(argument -> isGiven(parameters, argument))) {
			log.error("Give at least one of " + joinWithOr(SELECTING_CRITERIA) + ". EJBCA finds nothing without one of "
					+ "them; " + String.join(", ", NARROWING_CRITERIA) + " only narrow the search down.");
			throw new InvalidOptionException();
		}
		final JsonObject request = new JsonObject();
		addFlag(request, "searching_waiting", parameters, WAITING_ARG);
		addFlag(request, "searching_processed", parameters, PROCESSED_ARG);
		addFlag(request, "searching_expired", parameters, EXPIRED_ARG);
		addIfNotBlank(request, "subject_dn", parameters.get(SUBJECT_DN_ARG));
		addIfNotBlank(request, "email", parameters.get(EMAIL_ARG));

		final LocalDate createdAfter = readDate(parameters, CREATED_AFTER_ARG);
		final LocalDate createdBefore = readDate(parameters, CREATED_BEFORE_ARG);
		// EJBCA rejects a range where the two days are the same, not only a reversed one
		if (createdAfter != null && createdBefore != null && !createdAfter.isBefore(createdBefore)) {
			log.error(CREATED_AFTER_ARG + " must be an earlier day than " + CREATED_BEFORE_ARG + ".");
			throw new InvalidOptionException();
		}
		if (createdAfter != null) {
			request.addProperty("created_on_or_after", createdAfter.toString());
		}
		if (createdBefore != null) {
			request.addProperty("created_on_or_before", createdBefore.toString());
		}
		final Integer expiresIn = readInteger(parameters, EXPIRES_IN_ARG, 0);
		if (expiresIn != null) {
			// EJBCA takes this as a string
			request.addProperty("days_requests_expire_in", expiresIn.toString());
			// Not with --json, where everything printed goes to stdout and must be EJBCA's JSON only
			if (!isJsonOutput() && (isGiven(parameters, PROCESSED_ARG) || isGiven(parameters, EXPIRED_ARG))) {
				log.warn("With " + EXPIRES_IN_ARG + ", EJBCA ignores " + PROCESSED_ARG + " and " + EXPIRED_ARG
						+ " and only finds requests waiting for your approval.");
			}
		}
		final Integer maxResults = readInteger(parameters, MAX_RESULTS_ARG, 1);
		if (maxResults != null) {
			request.addProperty("max_number_of_results", maxResults);
		}
		final Integer page = readInteger(parameters, PAGE_ARG, 0);
		if (page != null) {
			request.addProperty("current_page", page);
		}
		return request;
	}

	/** @return the options joined as "a, b, c or d" */
	private static String joinWithOr(final List<String> arguments) {
		return String.join(", ", arguments.subList(0, arguments.size() - 1)) + " or " + arguments.get(arguments.size() - 1);
	}

	/** @return true if a flag was set, or an option was given a value that is not blank and so is sent */
	private static boolean isGiven(final ParameterContainer parameters, final String argument) {
		return FLAGS.contains(argument) ? parameters.containsKey(argument) : !StringUtils.isBlank(parameters.get(argument));
	}

	private static void addFlag(final JsonObject request, final String memberName, final ParameterContainer parameters,
			final String argument) {
		if (parameters.containsKey(argument)) {
			request.addProperty(memberName, true);
		}
	}

	private static void addIfNotBlank(final JsonObject json, final String memberName, final String value) {
		if (!StringUtils.isBlank(value)) {
			json.addProperty(memberName, value.trim());
		}
	}

	/**
	 * @return the day, or null if the option was left out
	 * @throws InvalidOptionException if it is not a yyyy-mm-dd date (the error has been logged)
	 */
	private static LocalDate readDate(final ParameterContainer parameters, final String argument)
			throws InvalidOptionException {
		final String value = parameters.get(argument);
		if (StringUtils.isBlank(value)) {
			return null;
		}
		try {
			return LocalDate.parse(value.trim());
		} catch (DateTimeParseException e) {
			log.error(argument + " must be a date in the form yyyy-mm-dd, for example 2026-01-31, but was '" + value + "'.");
			throw new InvalidOptionException();
		}
	}

	/** Describes one approval request on one line. */
	private static String describe(final JsonObject approval) {
		final Boolean canBeApprovedByMe = JsonUtil.getBoolean(approval, "can_be_approved_by_me");
		return "ID " + JsonUtil.getString(approval, "request_id") + "  " + JsonUtil.getString(approval, "request_type")
				+ "  " + JsonUtil.getString(approval, "status") + "  requested by "
				+ JsonUtil.getString(approval, "requested_by") + " on " + JsonUtil.getString(approval, "request_date")
				+ "  expires " + JsonUtil.getString(approval, "expiration_date")
				+ (Boolean.TRUE.equals(canBeApprovedByMe) ? "  you can approve" : "  you can not approve");
	}

	@Override
	public String getMainCommand() {
		return "search";
	}

	@Override
	public String getCommandDescription() {
		return "Search for approval requests by status, creation date, expiry, subject DN or e-mail.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Only requests you are allowed to see are found. At least one of "
				+ joinWithOr(SELECTING_CRITERIA) + " is required, since EJBCA finds nothing without one; "
				+ String.join(", ", NARROWING_CRITERIA) + " only narrow those requests down. With "
				+ EXPIRES_IN_ARG + ", EJBCA ignores " + PROCESSED_ARG + " and " + EXPIRED_ARG + " and only finds requests "
				+ "waiting for your approval. Prints the ID, type, status, requester, request and expiry dates of each "
				+ "request, and whether you can approve it. When there may be more results, the output says which "
				+ PAGE_ARG + " to ask for next. Add --json for EJBCA's raw response.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
