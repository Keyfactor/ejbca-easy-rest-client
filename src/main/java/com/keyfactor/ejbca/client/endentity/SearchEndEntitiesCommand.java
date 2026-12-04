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

import java.util.List;
import java.util.Locale;
import java.util.Objects;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Searches for end entities through /v2/endentity/search. Each search option adds one criterion, and an end entity
 * must match all of them.
 */
public class SearchEndEntitiesCommand extends EndEntityCommandBase {

	private static final Logger log = Logger.getLogger(SearchEndEntitiesCommand.class);

	private static final String QUERY_ARG = "--query";
	private static final String SUBJECT_DN_ARG = "--subjectdn";
	private static final String MATCH_ARG = "--match";
	private static final String CA_ARG = "--ca";
	private static final String CERTIFICATE_PROFILE_ARG = "--certificateprofile";
	private static final String END_ENTITY_PROFILE_ARG = "--endentityprofile";
	private static final String MODIFIED_AFTER_ARG = "--modifiedafter";
	private static final String MODIFIED_BEFORE_ARG = "--modifiedbefore";
	private static final String PAGE_SIZE_ARG = "--pagesize";
	private static final String PAGE_ARG = "--page";
	private static final String SORT_BY_ARG = "--sortby";
	private static final String SORT_ORDER_ARG = "--sortorder";

	static final int DEFAULT_PAGE_SIZE = 25;
	/** EJBCA rejects a larger page size. */
	static final int MAX_PAGE_SIZE = 1000;
	private static final String DEFAULT_MATCH = "LIKE";
	private static final String CASE_SENSITIVE = "EQUAL_CASE_SENSITIVE";
	private static final List<String> MATCH_OPERATIONS = List.of("LIKE", "EQUAL", CASE_SENSITIVE);
	private static final List<String> SORT_PROPERTIES = List.of("USERNAME", "SUBJECT_DN", "SUBJECT_ALT_NAME",
			"END_ENTITY_PROFILE", "CERTIFICATE_PROFILE", "CA", "STATUS", "UPDATE_TIME", "CREATED_TIME");
	private static final List<String> SORT_ORDERS = List.of("ASC", "DESC");

	/**
	 * A search option, and the criteria property and operation it sends. A null operation means {@value #MATCH_ARG}.
	 */
	private record Criterion(String argument, String property, String operation) {
	}

	/** The text options, of which EJBCA allows only one in a search. */
	private static final List<Criterion> TEXT_CRITERIA = List.of(
			new Criterion(QUERY_ARG, "QUERY", null),
			new Criterion(USERNAME_ARG, "USERNAME", null),
			new Criterion(SUBJECT_DN_ARG, "SUBJECT_DN", null));

	/** The other options. EJBCA only allows EQUAL for the names; for the dates the operation is not used. */
	private static final List<Criterion> OTHER_CRITERIA = List.of(
			new Criterion(CA_ARG, "CA", "EQUAL"),
			new Criterion(CERTIFICATE_PROFILE_ARG, "CERTIFICATE_PROFILE", "EQUAL"),
			new Criterion(END_ENTITY_PROFILE_ARG, "END_ENTITY_PROFILE", "EQUAL"),
			new Criterion(MODIFIED_AFTER_ARG, "MODIFIED_AFTER", "EQUAL"),
			new Criterion(MODIFIED_BEFORE_ARG, "MODIFIED_BEFORE", "EQUAL"));

	{
		registerOptionalArgument(QUERY_ARG, "text",
				"Find end entities whose username, subject DN or subject alternative name matches this text, compared "
						+ "as set by " + MATCH_ARG + ".");
		registerOptionalArgument(USERNAME_ARG, "Username",
				"Username. Faster than " + QUERY_ARG + ". Compared as set by " + MATCH_ARG + ".");
		registerOptionalArgument(SUBJECT_DN_ARG, "Subject DN",
				"Subject DN. Faster than " + QUERY_ARG + ". Compared as set by " + MATCH_ARG + ".");
		registerOptionalArgument(MATCH_ARG, "operation", "How " + QUERY_ARG + ", " + USERNAME_ARG + " and "
				+ SUBJECT_DN_ARG + " are compared: LIKE (contains), EQUAL (ignoring case) or EQUAL_CASE_SENSITIVE (not "
				+ "for " + QUERY_ARG + "). Default: " + DEFAULT_MATCH);
		registerOptionalArgument(CA_ARG, "CA Name", "Name of the end entity's CA.");
		registerOptionalArgument(CERTIFICATE_PROFILE_ARG, "Certificate Profile Name", "Certificate profile name.");
		registerOptionalArgument(END_ENTITY_PROFILE_ARG, "End Entity Profile Name", "End entity profile name.");
		registerOptionalArgument(STATUS_ARG, "status", "Comma separated list of statuses, for example NEW,GENERATED. "
				+ "An end entity matches if it has any of them. Use " + String.join(", ", STATUSES) + ".");
		registerOptionalArgument(MODIFIED_AFTER_ARG, "date",
				"Modified after this date, as yyyy-MM-dd, yyyy-MM-dd HH:mm or yyyy-MM-dd HH:mm:ss (with a space), in UTC "
						+ "unless an offset such as +01:00 is added.");
		registerOptionalArgument(MODIFIED_BEFORE_ARG, "date", "Modified before this date, like " + MODIFIED_AFTER_ARG + ".");
		registerOptionalArgument(PAGE_SIZE_ARG, "number",
				"Number of end entities per page, at most " + MAX_PAGE_SIZE + ". Default: " + DEFAULT_PAGE_SIZE);
		registerOptionalArgument(PAGE_ARG, "number", "Page to show, starting at 1. Default: 1");
		registerOptionalArgument(SORT_BY_ARG, "property", "Sort by " + String.join(", ", SORT_PROPERTIES)
				+ ". CA and the profiles are sorted by their database ID, not by name, and a page can then hold more than "
				+ PAGE_SIZE_ARG + " end entities.");
		registerOptionalArgument(SORT_ORDER_ARG, "order", "ASC or DESC. Only used with " + SORT_BY_ARG + ". Default: ASC");
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final JsonObject request = buildRequest(parameters);
		if (request == null) {
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = post(V2_PATH + "/search", request);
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
			int count = 0;
			final JsonElement endEntities = json.get("end_entities");
			if (endEntities != null && endEntities.isJsonArray()) {
				for (final JsonElement element : endEntities.getAsJsonArray()) {
					log.info(describe(element.getAsJsonObject()));
					count++;
				}
			}
			final int page = request.get("current_page").getAsInt();
			log.info(count + " end entit" + (count == 1 ? "y" : "ies") + " found on page " + page + ".");
			if (Boolean.TRUE.equals(JsonUtil.getBoolean(json, "more_results"))) {
				log.info("There are more. Run again with " + PAGE_ARG + " " + (page + 1) + " to see the next page.");
			}
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | ClassCastException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	/**
	 * Builds the search request from the options, with the checks EJBCA makes, so an invalid search sends no request.
	 *
	 * @return the request, or null if the options are invalid (the error has been logged)
	 */
	JsonObject buildRequest(final ParameterContainer parameters) {
		final String match = StringUtils.isBlank(parameters.get(MATCH_ARG)) ? DEFAULT_MATCH
				: parameters.get(MATCH_ARG).trim().toUpperCase(Locale.ROOT);
		if (!MATCH_OPERATIONS.contains(match)) {
			log.error(MATCH_ARG + " must be one of " + String.join(", ", MATCH_OPERATIONS) + ".");
			return null;
		}
		final JsonArray criteria = new JsonArray();
		Criterion textCriterion = null;
		for (final Criterion criterion : TEXT_CRITERIA) {
			final String value = parameters.get(criterion.argument());
			if (!StringUtils.isBlank(value)) {
				if (textCriterion != null) {
					log.error("Give only one of " + QUERY_ARG + ", " + USERNAME_ARG + " and " + SUBJECT_DN_ARG
							+ ": EJBCA allows only one of them in a search.");
					return null;
				}
				textCriterion = criterion;
				criteria.add(toCriterion(criterion.property(), value, match));
			}
		}
		if (textCriterion == null && !StringUtils.isBlank(parameters.get(MATCH_ARG))) {
			log.error(MATCH_ARG + " only applies to " + QUERY_ARG + ", " + USERNAME_ARG + " and " + SUBJECT_DN_ARG
					+ ", and none of them was given.");
			return null;
		}
		if (textCriterion != null && textCriterion.argument().equals(QUERY_ARG) && CASE_SENSITIVE.equals(match)) {
			log.error(QUERY_ARG + " can not be compared with " + CASE_SENSITIVE + ". Use " + USERNAME_ARG + " or "
					+ SUBJECT_DN_ARG + " for a case sensitive search.");
			return null;
		}
		for (final Criterion criterion : OTHER_CRITERIA) {
			final String value = parameters.get(criterion.argument());
			if (!StringUtils.isBlank(value)) {
				criteria.add(toCriterion(criterion.property(), value.trim(), criterion.operation()));
			}
		}
		final String statuses = parameters.get(STATUS_ARG);
		if (!StringUtils.isBlank(statuses)) {
			for (final String status : statuses.split(",")) {
				if (status.isBlank()) {
					continue;
				}
				final String name = status.trim().toUpperCase(Locale.ROOT);
				if (!STATUSES.contains(name)) {
					log.error("Unknown status '" + status.trim() + "' in " + STATUS_ARG + ". Use "
							+ String.join(", ", STATUSES) + ".");
					return null;
				}
				criteria.add(toCriterion("STATUS", name, "EQUAL"));
			}
		}
		if (criteria.isEmpty()) {
			log.error("Give at least one search option, for example " + QUERY_ARG + " or " + STATUS_ARG + ".");
			return null;
		}
		final Integer pageSize = readInteger(parameters, PAGE_SIZE_ARG, DEFAULT_PAGE_SIZE, 1, MAX_PAGE_SIZE);
		final Integer page = readInteger(parameters, PAGE_ARG, 1, 1, Integer.MAX_VALUE);
		if (pageSize == null || page == null) {
			return null;
		}
		final JsonObject request = new JsonObject();
		request.addProperty("max_number_of_results", pageSize);
		request.addProperty("current_page", page);
		request.add("criteria", criteria);
		final String sortBy = parameters.get(SORT_BY_ARG);
		final String sortOrder = parameters.get(SORT_ORDER_ARG);
		if (!StringUtils.isBlank(sortBy)) {
			final String property = sortBy.trim().toUpperCase(Locale.ROOT);
			final String order = StringUtils.isBlank(sortOrder) ? "ASC" : sortOrder.trim().toUpperCase(Locale.ROOT);
			if (!SORT_PROPERTIES.contains(property) || !SORT_ORDERS.contains(order)) {
				log.error(SORT_BY_ARG + " must be one of " + String.join(", ", SORT_PROPERTIES) + ", and " + SORT_ORDER_ARG
						+ " ASC or DESC.");
				return null;
			}
			final JsonObject sort = new JsonObject();
			sort.addProperty("property", property);
			sort.addProperty("operation", order);
			request.add("sort_operation", sort);
		} else if (!StringUtils.isBlank(sortOrder)) {
			log.error(SORT_ORDER_ARG + " requires " + SORT_BY_ARG + ".");
			return null;
		}
		return request;
	}

	/**
	 * Parses an integer option.
	 *
	 * @return the value, the default if the option was left out, or null if it is not an integer from
	 *         <code>minimum</code> to <code>maximum</code> (the error has been logged)
	 */
	private Integer readInteger(final ParameterContainer parameters, final String argument, final int defaultValue,
			final int minimum, final int maximum) {
		final String value = parameters.get(argument);
		if (StringUtils.isBlank(value)) {
			return defaultValue;
		}
		try {
			final int parsed = Integer.parseInt(value.trim());
			if (parsed >= minimum && parsed <= maximum) {
				return parsed;
			}
		} catch (NumberFormatException e) {
			// Reported below
		}
		log.error(argument + " must be an integer from " + minimum
				+ (maximum == Integer.MAX_VALUE ? " up" : " to " + maximum) + ", but was '" + value + "'.");
		return null;
	}

	private static JsonObject toCriterion(final String property, final String value, final String operation) {
		final JsonObject criterion = new JsonObject();
		criterion.addProperty("property", property);
		criterion.addProperty("value", value);
		criterion.addProperty("operation", operation);
		return criterion;
	}

	/** Describes one end entity on one line, leaving out the e-mail and alternative name when it has none. */
	private static String describe(final JsonObject endEntity) {
		final StringBuilder line = new StringBuilder()
				.append(JsonUtil.getString(endEntity, "username")).append("  ")
				.append(Objects.toString(JsonUtil.getString(endEntity, "dn"), "-")).append("  ")
				.append(Objects.toString(JsonUtil.getString(endEntity, "status"), "-")).append("  token ")
				.append(Objects.toString(JsonUtil.getString(endEntity, "token"), "-"));
		final String subjectAltName = JsonUtil.getString(endEntity, "subject_alt_name");
		if (!StringUtils.isBlank(subjectAltName)) {
			line.append("  alt name: ").append(subjectAltName);
		}
		final String email = JsonUtil.getString(endEntity, "email");
		if (!StringUtils.isBlank(email)) {
			line.append("  e-mail: ").append(email);
		}
		return line.toString();
	}

	@Override
	public String getMainCommand() {
		return "search";
	}

	@Override
	public String getCommandDescription() {
		return "Search for end entities by username, subject, CA, profile, status and modification date.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Each option adds a criterion, and an end entity must match all of them, "
				+ "except that " + STATUS_ARG + " matches any of its statuses. At least one is required. EJBCA allows "
				+ "only one of " + QUERY_ARG + ", " + USERNAME_ARG + " and " + SUBJECT_DN_ARG + ". An unknown CA or "
				+ "profile name, or one you are not authorized to, gives an error. Prints the username, subject DN, "
				+ "status and token type of each end entity. Add --json for the full response, including extension data. "
				+ "Requires EJBCA Enterprise.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
