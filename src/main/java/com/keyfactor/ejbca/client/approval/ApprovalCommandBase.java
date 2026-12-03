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

import java.io.Serial;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import org.apache.commons.lang3.StringUtils;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.JsonUtil;

/**
 * Base class for the commands under <code>approval</code>, which call the v1 approval REST resource. Holds the
 * request ID option and the readable output of approval steps, which <code>get</code> and <code>process</code> share.
 */
public abstract class ApprovalCommandBase extends ErceRestCommandBase {

	/** Path of the v1 approval resource, relative to the REST API root. */
	protected static final String PATH = "/v1/approval";

	protected static final String REQUEST_ID_ARG = "--requestid";

	private static final String MAIN_COMMAND = "approval";

	@Override
	public String getMainCommand() {
		return MAIN_COMMAND;
	}

	@Override
	public String[] getCommandPath() {
		return new String[] { MAIN_COMMAND };
	}

	/**
	 * Registers the mandatory {@value #REQUEST_ID_ARG} option. Read it with {@link #readRequestId(ParameterContainer)}.
	 */
	protected void registerRequestIdParameter() {
		registerMandatoryArgument(REQUEST_ID_ARG, "Request ID", "ID of the approval request, a positive integer.");
	}

	/**
	 * Reads {@value #REQUEST_ID_ARG}. EJBCA answers 400 for an ID that is not positive, so it is checked here and no
	 * request is sent.
	 *
	 * @return the request ID, or null if it is not a positive integer (the error has been logged)
	 */
	protected Integer readRequestId(final ParameterContainer parameters) {
		final String value = parameters.get(REQUEST_ID_ARG);
		try {
			final int requestId = Integer.parseInt(StringUtils.trimToEmpty(value));
			if (requestId > 0) {
				return requestId;
			}
		} catch (NumberFormatException e) {
			// Reported below
		}
		getLogger().error(REQUEST_ID_ARG + " must be a positive integer, but was '" + value + "'.");
		return null;
	}

	/**
	 * Thrown when an option is invalid. The error has been logged, so the command only needs to fail.
	 */
	protected static final class InvalidOptionException extends Exception {
		@Serial
        private static final long serialVersionUID = 1L;
	}

	/**
	 * Parses an integer option.
	 *
	 * @return the value, or null if the option was left out
	 * @throws InvalidOptionException if it is not an integer of at least <code>minimum</code> (the error has been
	 *         logged)
	 */
	protected Integer readInteger(final ParameterContainer parameters, final String argument, final int minimum)
			throws InvalidOptionException {
		final String value = parameters.get(argument);
		if (StringUtils.isBlank(value)) {
			return null;
		}
		try {
			final int parsed = Integer.parseInt(value.trim());
			if (parsed >= minimum) {
				return parsed;
			}
		} catch (NumberFormatException e) {
			// Reported below
		}
		getLogger().error(argument + " must be an integer of at least " + minimum + ", but was '" + value + "'.");
		throw new InvalidOptionException();
	}

	/**
	 * Describes the performed steps and the next step of an approval request, as returned by
	 * <code>/v1/approval/{request_id}</code>.
	 */
	protected static List<String> describeSteps(final JsonObject approvalRequest) {
		final List<String> lines = new ArrayList<>();
		final List<JsonObject> performedSteps = getObjects(approvalRequest, "performed_steps");
		final String totalSteps = JsonUtil.getString(approvalRequest, "total_steps");
		lines.add("Approval steps: " + performedSteps.size() + " of " + Objects.toString(totalSteps, "-")
				+ " performed");
		for (final JsonObject step : performedSteps) {
			lines.add("Step " + JsonUtil.getString(step, "step_number") + ":");
			lines.addAll(describeStep(step));
		}
		final JsonObject nextStep = getObject(approvalRequest, "next_step");
		if (nextStep != null) {
			lines.add("Next step: step " + JsonUtil.getString(nextStep, "step_number"));
			lines.addAll(describeStep(nextStep));
		}
		return lines;
	}

	/**
	 * Describes an approval step as indented lines: one per approval or partition, with the properties a partition
	 * asks for. The step comes from <code>performed_steps</code> or <code>next_step</code> in EJBCA's response.
	 * Partitioned approval profiles list their partitions in <code>partition_list</code>; accumulative ones list the
	 * approvals in <code>approval_list</code>.
	 */
	protected static List<String> describeStep(final JsonObject step) {
		final List<String> lines = new ArrayList<>();
		for (final JsonObject partition : getObjects(step, "partition_list")) {
			final String name = JsonUtil.getString(partition, "name");
			final List<JsonObject> properties = getObjects(partition, "property_list");
			// EJBCA only fills in the identifier for a partition with properties, and sends 0 for the others
			final String identifier = JsonUtil.getString(partition, "partition_identifier");
			final boolean knownIdentifier = identifier != null && !(properties.isEmpty() && "0".equals(identifier));
			lines.add("  Partition" + (knownIdentifier ? " " + identifier : "") + (name == null ? "" : " (" + name + ")")
					+ ": " + describeApproval(partition));
			for (final JsonObject property : properties) {
				lines.add("    " + describeProperty(property));
			}
		}
		for (final JsonObject approval : getObjects(step, "approval_list")) {
			final StringBuilder line = new StringBuilder("  ").append(describeApproval(approval));
			final Long remaining = JsonUtil.getLong(approval, "remaining_approvals");
			if (remaining != null) {
				line.append(", ").append(remaining).append(" approval(s) remaining");
			}
			// EJBCA only checks the administrator's roles here, not whether they created the request themselves, so
			// this is true on a request the administrator may not approve (found in QA against EJBCA 9.10)
			final Boolean canApprove = JsonUtil.getBoolean(approval, "can_approve");
			if (canApprove != null) {
				line.append(canApprove ? ", your roles may approve" : ", your roles may not approve");
			}
			lines.add(line.toString());
		}
		return lines;
	}

	/** Describes the action, administrator, date and comment of one approval, leaving out what EJBCA did not send. */
	private static String describeApproval(final JsonObject approval) {
		final StringBuilder description = new StringBuilder(
				Objects.toString(JsonUtil.getString(approval, "approval_action"), "-"));
		final String admin = JsonUtil.getString(approval, "approval_admin");
		if (admin != null) {
			description.append(" by ").append(admin);
		}
		final String date = JsonUtil.getString(approval, "approval_date");
		if (date != null) {
			description.append(" on ").append(date);
		}
		final String comment = JsonUtil.getString(approval, "approval_comment");
		if (comment != null) {
			description.append(", comment: ").append(comment);
		}
		return description.toString();
	}

	private static String describeProperty(final JsonObject property) {
		final StringBuilder description = new StringBuilder("Property '")
				.append(JsonUtil.getString(property, "label")).append("'");
		final String type = JsonUtil.getString(property, "type");
		if (type != null) {
			description.append(" (").append(type).append(")");
		}
		description.append(": ").append(StringUtils.defaultIfEmpty(JsonUtil.getString(property, "value"), "-"));
		final List<String> possibleValues = new ArrayList<>();
		final JsonElement values = property.get("possible_values");
		if (values != null && values.isJsonArray()) {
			for (final JsonElement value : values.getAsJsonArray()) {
				possibleValues.add(value.getAsString());
			}
		}
		if (!possibleValues.isEmpty()) {
			description.append(", possible values: ").append(String.join(", ", possibleValues));
		}
		return description.toString();
	}

	/**
	 * @return the objects in a JSON array member, or an empty list if the member is missing, null or not an array
	 */
	protected static List<JsonObject> getObjects(final JsonObject json, final String memberName) {
		final List<JsonObject> objects = new ArrayList<>();
		final JsonElement element = json.get(memberName);
		if (element != null && element.isJsonArray()) {
			final JsonArray array = element.getAsJsonArray();
			for (final JsonElement member : array) {
				if (member.isJsonObject()) {
					objects.add(member.getAsJsonObject());
				}
			}
		}
		return objects;
	}

	/**
	 * @return the object member, or null if it is missing, null or not an object
	 */
	protected static JsonObject getObject(final JsonObject json, final String memberName) {
		final JsonElement element = json.get(memberName);
		return element != null && element.isJsonObject() ? element.getAsJsonObject() : null;
	}
}
