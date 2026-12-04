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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.List;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Approves or rejects an approval request, through /v1/approval/{request_id}/process.
 */
public class ProcessApprovalCommand extends ApprovalCommandBase {

	private static final Logger log = Logger.getLogger(ProcessApprovalCommand.class);

	private static final String APPROVE_ARG = "--approve";
	private static final String REJECT_ARG = "--reject";
	private static final String COMMENT_ARG = "--comment";
	private static final String PARTITIONS_FILE_ARG = "--partitionsfile";

	/** A partitions file is a short list. A larger file is most likely the wrong file, and is not read. */
	static final long MAX_PARTITIONS_FILE_SIZE = 1024 * 1024;

	/**
	 * The request types that are finished with 'certificate finalize': an enrollment, or a key recovery, that waited
	 * for approval.
	 */
	private static final List<String> FINALIZE_TYPES = List.of("Add End Entity", "Edit End Entity", "Key Recovery");
	/** The statuses in which EJBCA lets 'certificate finalize' go ahead. */
	private static final List<String> FINALIZE_STATUSES = List.of("APPROVED", "EXECUTED");

	{
		registerRequestIdParameter();
		registerFlag(APPROVE_ARG, "Approve the request. Either this or " + REJECT_ARG + " is required.");
		registerFlag(REJECT_ARG, "Reject the request. Either this or " + APPROVE_ARG + " is required.");
		registerOptionalArgument(COMMENT_ARG, "text", "Comment stored with the approval or rejection.");
		registerOptionalArgument(PARTITIONS_FILE_ARG, "filename",
				"JSON file with the partitions to approve or reject and the properties they ask for, as a list: "
						+ "[{\"partition_identifier\": 123, \"property_list\": [{\"label\": \"...\", \"value\": \"...\"}]}]. "
						+ "Only needed for approval profiles whose partitions ask for properties. Without it, the next "
						+ "partition of the current step is approved or rejected.");
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final Integer requestId = readRequestId(parameters);
		if (requestId == null) {
			return CommandResult.CLI_FAILURE;
		}
		final boolean approve = parameters.containsKey(APPROVE_ARG);
		if (approve == parameters.containsKey(REJECT_ARG)) {
			log.error("Give either " + APPROVE_ARG + " or " + REJECT_ARG + ".");
			return CommandResult.CLI_FAILURE;
		}
		final JsonObject request = new JsonObject();
		// Always sent: EJBCA reads it without checking for null
		request.addProperty("approve", approve);
		final String comment = parameters.get(COMMENT_ARG);
		if (!StringUtils.isBlank(comment)) {
			request.addProperty("comment", comment);
		}
		final String partitionsFile = parameters.get(PARTITIONS_FILE_ARG);
		if (!StringUtils.isBlank(partitionsFile)) {
			final JsonArray partitions = readPartitionsFile(partitionsFile);
			if (partitions == null) {
				return CommandResult.CLI_FAILURE;
			}
			request.add("approval_partitions", partitions);
		}
		final RestResponse response;
		try {
			response = post(PATH + "/" + requestId + "/process", request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			final CommandResult result = reportFailure(response);
			final String decision = approve ? "approval" : "rejection";
			if (response.getStatusCode() == 500) {
				// EJBCA answers 500 when the approval was stored but carrying out the approved action failed
				log.error("The " + decision + " may still have been stored. Run 'approval status " + REQUEST_ID_ARG + " "
						+ requestId + "' to check.");
			} else if (request.has("approval_partitions") && request.getAsJsonArray("approval_partitions").size() > 1) {
				// EJBCA checks and stores the partitions one at a time, so the ones before the failing one are kept, and
				// a retry is refused because this administrator has then partly approved the request
				log.error("EJBCA handles the partitions one at a time, so the " + decision + " of the partitions before "
						+ "the failing one may already have been stored. Run 'approval get " + REQUEST_ID_ARG + " "
						+ requestId + "' to check before trying again.");
			}
			return result;
		}
		if (isJsonOutput()) {
			log.info(response.getBody());
			return CommandResult.SUCCESS;
		}
		try {
			describeResult(response.getBodyAsJsonObject(), requestId, approve);
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | ClassCastException
				| NumberFormatException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	/**
	 * Reads the partitions file, which must hold a JSON array of objects. EJBCA checks the partitions and properties
	 * themselves.
	 *
	 * @return the partitions, or null if the file can not be read or does not hold a JSON array of objects (the error
	 *         has been logged)
	 */
	private JsonArray readPartitionsFile(final String fileName) {
		final JsonElement content;
		try {
			final Path path = Path.of(fileName);
			if (Files.size(path) > MAX_PARTITIONS_FILE_SIZE) {
				log.error("File " + fileName + " is larger than " + MAX_PARTITIONS_FILE_SIZE / 1024
						+ " KiB, which is too large for a partitions file.");
				return null;
			}
			content = JsonParser.parseString(Files.readString(path, StandardCharsets.UTF_8));
		} catch (NoSuchFileException e) {
			log.error("File " + fileName + " was not found.");
			return null;
		} catch (IOException e) {
			log.error("File " + fileName + " can not be read: " + e.getMessage());
			return null;
		} catch (JsonParseException e) {
			log.error("File " + fileName + " is not valid JSON: " + e.getMessage());
			return null;
		}
		if (!content.isJsonArray()) {
			log.error("File " + fileName + " must hold a JSON array of partitions, such as [{\"partition_identifier\": "
					+ "123, \"property_list\": [...]}].");
			return null;
		}
		for (final JsonElement partition : content.getAsJsonArray()) {
			if (!partition.isJsonObject()) {
				log.error("File " + fileName + " must hold a JSON array of partitions, but it contains '" + partition
						+ "', which is not a JSON object.");
				return null;
			}
		}
		return content.getAsJsonArray();
	}

	/** Logs the status of the request after it was processed, and what to do next. */
	private void describeResult(final JsonObject json, final int requestId, final boolean approve) {
		final String status = JsonUtil.getString(json, "status");
		// One approval may be only one of several the request needs, so this describes the administrator's decision,
		// and the status says where the request stands
		log.info("Your " + (approve ? "approval" : "rejection") + " of approval request " + requestId
				+ " was recorded. Status: " + status);
		final JsonObject nextStep = getObject(json, "next_step");
		if (nextStep != null) {
			log.info("Next step: step " + JsonUtil.getString(nextStep, "step_number"));
			for (final String line : describeStep(nextStep)) {
				log.info(line);
			}
		} else if ("PENDING".equals(status)) {
			log.info("More approvals are needed. Run 'approval get " + REQUEST_ID_ARG + " " + requestId
					+ "' to see the next step.");
		}
		if (FINALIZE_STATUSES.contains(status) && FINALIZE_TYPES.contains(JsonUtil.getString(json, "request_type"))) {
			// 'endentity add' and 'edit' make requests of the same types, and need nothing more once approved
			log.info("If this was a certificate enrollment or a key recovery, the requester can now run 'certificate "
					+ "finalize " + REQUEST_ID_ARG + " " + requestId + "' to get the certificate or keystore. If it was "
					+ "made with 'endentity add' or 'endentity edit', EJBCA has made the change and nothing more is needed.");
		}
	}

	@Override
	public String getMainCommand() {
		return "process";
	}

	@Override
	public String getCommandDescription() {
		return "Approve or reject an approval request.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Give " + APPROVE_ARG + " or " + REJECT_ARG + ". EJBCA does not let an "
				+ "administrator approve a request they created, edited or already partly approved. When the request is "
				+ "fully approved, the status becomes APPROVED, or EXECUTED once EJBCA has carried out the action; for an "
				+ "enrollment or a key recovery, the requester can then run 'certificate finalize'. With a partitions file "
				+ "that lists several partitions, EJBCA handles them one at a time, so if one fails, the ones before it "
				+ "may already have been stored. If EJBCA answers 500, the approval may have been stored "
				+ "even though carrying out the action failed; check with 'approval status'. Add --json for EJBCA's raw "
				+ "response.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
