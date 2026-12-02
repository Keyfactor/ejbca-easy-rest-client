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
package com.keyfactor.ejbca.client.certificate;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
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
 * Searches for certificates through /v2/certificate/search. Each search option adds one criterion, and a certificate
 * must match all of them.
 */
public class SearchCertificatesCommand extends CertificateCommandBase {

	private static final Logger log = Logger.getLogger(SearchCertificatesCommand.class);

	private static final String QUERY_ARG = "--query";
	private static final String SUBJECT_DN_ARG = "--subjectdn";
	private static final String SUBJECT_ALT_NAME_ARG = "--subjectaltname";
	private static final String STATUS_ARG = "--status";
	private static final String MATCH_ARG = "--match";
	private static final String ISSUED_AFTER_ARG = "--issuedafter";
	private static final String ISSUED_BEFORE_ARG = "--issuedbefore";
	private static final String EXPIRES_AFTER_ARG = "--expiresafter";
	private static final String EXPIRES_BEFORE_ARG = "--expiresbefore";
	private static final String REVOKED_AFTER_ARG = "--revokedafter";
	private static final String REVOKED_BEFORE_ARG = "--revokedbefore";
	private static final String PAGE_SIZE_ARG = "--pagesize";
	private static final String PAGE_ARG = "--page";
	private static final String SORT_BY_ARG = "--sortby";
	private static final String SORT_ORDER_ARG = "--sortorder";

	static final int DEFAULT_PAGE_SIZE = 25;
	private static final String DEFAULT_MATCH = "EQUAL";
	private static final List<String> MATCH_OPERATIONS = List.of("EQUAL", "LIKE", "BEGINS_WITH");

	/** A search option, and the criteria property and operation it sends. A null operation means {@value #MATCH_ARG}. */
	private record Criterion(String argument, String property, String operation) {
	}

	private static final List<Criterion> CRITERIA = List.of(
			new Criterion(QUERY_ARG, "QUERY", "LIKE"),
			new Criterion(USERNAME_ARG, "USERNAME", null),
			new Criterion(SUBJECT_DN_ARG, "SUBJECT_DN", null),
			new Criterion(SUBJECT_ALT_NAME_ARG, "SUBJECT_ALT_NAME", null),
			new Criterion(SERIAL_NUMBER_ARG, "SERIAL_NUMBER", "EQUAL"),
			new Criterion(CA_ARG, "CA", "EQUAL"),
			new Criterion(CERTIFICATE_PROFILE_ARG, "CERTIFICATE_PROFILE", "EQUAL"),
			new Criterion(END_ENTITY_PROFILE_ARG, "END_ENTITY_PROFILE", "EQUAL"),
			new Criterion(ISSUED_AFTER_ARG, "ISSUED_DATE", "AFTER"),
			new Criterion(ISSUED_BEFORE_ARG, "ISSUED_DATE", "BEFORE"),
			new Criterion(EXPIRES_AFTER_ARG, "EXPIRE_DATE", "AFTER"),
			new Criterion(EXPIRES_BEFORE_ARG, "EXPIRE_DATE", "BEFORE"),
			new Criterion(REVOKED_AFTER_ARG, "REVOCATION_DATE", "AFTER"),
			new Criterion(REVOKED_BEFORE_ARG, "REVOCATION_DATE", "BEFORE"));

	/** Certificate status codes in the response, from EJBCA's CertificateConstants. */
	private static final Map<Integer, String> STATUS_NAMES = Map.of(
			0, "Unassigned",
			10, "Inactive",
			11, "Rollover pending",
			20, "Active",
			21, "Active (notified about expiration)",
			40, "Revoked",
			60, "Archived");

	{
		registerOptionalArgument(QUERY_ARG, "text",
				"Find certificates whose username, subject DN, subject alternative name, serial number or external "
						+ "account binding ID contains this text.");
		registerOptionalArgument(USERNAME_ARG, "Username", "Username of the end entity. Compared as set by " + MATCH_ARG + ".");
		registerOptionalArgument(SUBJECT_DN_ARG, "Subject DN", "Subject DN. Compared as set by " + MATCH_ARG + ".");
		registerOptionalArgument(SUBJECT_ALT_NAME_ARG, "Subject Alt Name",
				"Subject alternative name. Compared as set by " + MATCH_ARG + ".");
		registerOptionalArgument(MATCH_ARG, "operation", "How " + USERNAME_ARG + ", " + SUBJECT_DN_ARG + " and "
				+ SUBJECT_ALT_NAME_ARG + " are compared: EQUAL, LIKE (contains) or BEGINS_WITH. Default: " + DEFAULT_MATCH);
		registerOptionalArgument(SERIAL_NUMBER_ARG, "Serial number", "Serial number, in hex or decimal.");
		registerOptionalArgument(CA_ARG, "CA Name", "Name of the issuing CA.");
		registerOptionalArgument(CERTIFICATE_PROFILE_ARG, "Certificate Profile Name", "Certificate profile name.");
		registerOptionalArgument(END_ENTITY_PROFILE_ARG, "End Entity Profile Name", "End entity profile name.");
		registerOptionalArgument(STATUS_ARG, "status",
				"Comma separated list of statuses, for example CERT_ACTIVE,CERT_REVOKED. Use CERT_ACTIVE, CERT_REVOKED, "
						+ "CERT_NOTIFIEDABOUTEXPIRATION or a revocation reason such as REVOCATION_REASON_KEYCOMPROMISE.");
		registerOptionalArgument(ISSUED_AFTER_ARG, "date", "Issued after this ISO 8601 date, for example 2026-01-01T00:00:00Z.");
		registerOptionalArgument(ISSUED_BEFORE_ARG, "date", "Issued before this ISO 8601 date.");
		registerOptionalArgument(EXPIRES_AFTER_ARG, "date", "Expires after this ISO 8601 date.");
		registerOptionalArgument(EXPIRES_BEFORE_ARG, "date", "Expires before this ISO 8601 date.");
		registerOptionalArgument(REVOKED_AFTER_ARG, "date", "Revoked after this ISO 8601 date.");
		registerOptionalArgument(REVOKED_BEFORE_ARG, "date", "Revoked before this ISO 8601 date.");
		registerOptionalArgument(PAGE_SIZE_ARG, "number", "Number of certificates per page. Default: " + DEFAULT_PAGE_SIZE);
		registerOptionalArgument(PAGE_ARG, "number", "Page to show, starting at 1. Default: 1");
		registerOptionalArgument(SORT_BY_ARG, "property",
				"Sort by USERNAME, ISSUER_DN, SUBJECT_DN, EXTERNAL_ACCOUNT_BINDING_ID, END_ENTITY_PROFILE, "
						+ "CERTIFICATE_PROFILE, STATUS, TAG, TYPE, UPDATE_TIME, ISSUED_DATE, EXPIRE_DATE or REVOCATION_DATE.");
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
			if (json.has("certificates")) {
				for (final JsonElement element : json.getAsJsonArray("certificates")) {
					log.info(describe(element.getAsJsonObject()));
					count++;
				}
			}
			// EJBCA's total_certs is not the total number of matches (only the certificates up to this page), so it
			// is not shown. A full page means there may be more.
			final JsonObject pagination = request.getAsJsonObject("pagination");
			final int page = pagination.get("current_page").getAsInt();
			log.info(count + " certificate(s) found on page " + page + ".");
			if (count > 0 && count == pagination.get("page_size").getAsInt()) {
				log.info("There may be more. Run again with " + PAGE_ARG + " " + (page + 1) + " to see the next page.");
			}
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | ClassCastException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	/**
	 * Builds the search request from the options.
	 *
	 * @return the request, or null if the options are invalid (the error has been logged)
	 */
	JsonObject buildRequest(final ParameterContainer parameters) {
		final String match = StringUtils.isBlank(parameters.get(MATCH_ARG)) ? DEFAULT_MATCH
				: parameters.get(MATCH_ARG).toUpperCase(Locale.ROOT);
		if (!MATCH_OPERATIONS.contains(match)) {
			log.error(MATCH_ARG + " must be one of " + String.join(", ", MATCH_OPERATIONS) + ".");
			return null;
		}
		final JsonArray criteria = new JsonArray();
		for (final Criterion criterion : CRITERIA) {
			final String value = parameters.get(criterion.argument());
			if (!StringUtils.isBlank(value)) {
				criteria.add(toCriterion(criterion.property(), value, Objects.requireNonNullElse(criterion.operation(), match)));
			}
		}
		final String statuses = parameters.get(STATUS_ARG);
		if (!StringUtils.isBlank(statuses)) {
			for (final String status : statuses.split(",")) {
				if (!status.isBlank()) {
					criteria.add(toCriterion("STATUS", status.trim(), "EQUAL"));
				}
			}
		}
		if (criteria.isEmpty()) {
			log.error("Give at least one search option, for example " + QUERY_ARG + " or " + STATUS_ARG + ".");
			return null;
		}
		final Integer pageSize = readInteger(parameters, PAGE_SIZE_ARG, DEFAULT_PAGE_SIZE, 1);
		final Integer page = readInteger(parameters, PAGE_ARG, 1, 1);
		if (pageSize == null || page == null) {
			return null;
		}
		final JsonObject pagination = new JsonObject();
		pagination.addProperty("page_size", pageSize);
		pagination.addProperty("current_page", page);

		final JsonObject request = new JsonObject();
		request.add("pagination", pagination);
		final String sortBy = parameters.get(SORT_BY_ARG);
		if (!StringUtils.isBlank(sortBy)) {
			final String sortOrder = parameters.get(SORT_ORDER_ARG);
			final JsonObject sort = new JsonObject();
			sort.addProperty("property", sortBy.toUpperCase(Locale.ROOT));
			sort.addProperty("operation", StringUtils.isBlank(sortOrder) ? "ASC" : sortOrder.toUpperCase(Locale.ROOT));
			request.add("sort", sort);
		} else if (!StringUtils.isBlank(parameters.get(SORT_ORDER_ARG))) {
			log.error(SORT_ORDER_ARG + " requires " + SORT_BY_ARG + ".");
			return null;
		}
		request.add("criteria", criteria);
		return request;
	}

	private static JsonObject toCriterion(final String property, final String value, final String operation) {
		final JsonObject criterion = new JsonObject();
		criterion.addProperty("property", property);
		criterion.addProperty("value", value);
		criterion.addProperty("operation", operation);
		return criterion;
	}

	/**
	 * Describes one certificate on one line. The v2 search response uses camelCase member names, unlike the rest of
	 * the REST API.
	 */
	private static String describe(final JsonObject certificate) {
		final Long status = JsonUtil.getLong(certificate, "status");
		final String statusName = status == null ? "-" : STATUS_NAMES.getOrDefault(status.intValue(), "Status " + status);
		final Long expireDate = JsonUtil.getLong(certificate, "expireDate");
		return JsonUtil.getString(certificate, "serialNumber") + "  " + JsonUtil.getString(certificate, "subjectDN") + "  "
				+ statusName + "  expires " + (expireDate == null ? "-" : Instant.ofEpochMilli(expireDate)) + "  issuer: "
				+ JsonUtil.getString(certificate, "issuerDN");
	}

	@Override
	public String getMainCommand() {
		return "search";
	}

	@Override
	public String getCommandDescription() {
		return "Search for certificates by username, subject, profile, status, dates and more.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Each option adds a criterion, and a certificate must match all of them. "
				+ "At least one is required. EJBCA allows only one of " + QUERY_ARG + ", " + USERNAME_ARG + ", "
				+ SUBJECT_DN_ARG + ", " + SUBJECT_ALT_NAME_ARG + " and " + SERIAL_NUMBER_ARG + " in a search. Prints the serial number, subject DN, status, expiry date and issuer of each "
				+ "certificate. Add --json for the full response, including the certificates themselves.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
