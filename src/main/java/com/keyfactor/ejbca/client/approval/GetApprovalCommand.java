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

import java.util.LinkedHashMap;
import java.util.Map;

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
 * Shows one approval request, with its approval steps, through /v1/approval/{request_id}.
 */
public class GetApprovalCommand extends ApprovalCommandBase {

	private static final Logger log = Logger.getLogger(GetApprovalCommand.class);

	/**
	 * The members of the response that describe the request, and their labels. EJBCA only sends the ones that apply to
	 * the request type, and only those are printed.
	 */
	private static final Map<String, String> FIELDS = new LinkedHashMap<>();
	static {
		FIELDS.put("request_id", "Request ID");
		FIELDS.put("request_type", "Type");
		FIELDS.put("status", "Status");
		FIELDS.put("request_date", "Requested");
		FIELDS.put("expiration_date", "Expires");
		FIELDS.put("end_entity_name", "End entity");
		FIELDS.put("end_entity_status", "End entity status");
		FIELDS.put("ca_name", "CA");
		FIELDS.put("certificate_profile_name", "Certificate profile");
		FIELDS.put("end_entity_profile_name", "End entity profile");
		FIELDS.put("issuer_dn", "Issuer DN");
		FIELDS.put("subject_dn", "Subject DN");
		FIELDS.put("subject_alternative_name", "Subject alternative name");
		FIELDS.put("email", "E-mail");
		FIELDS.put("serial_number", "Serial number");
		FIELDS.put("key_algorithm", "Key algorithm");
		FIELDS.put("token", "Token type");
		FIELDS.put("key_recoverable", "Key recoverable");
		FIELDS.put("reason", "Revocation reason");
		FIELDS.put("revocation_date", "Revocation date");
		FIELDS.put("invalidity_date", "Invalidity date");
		FIELDS.put("acme_account_id", "ACME account ID");
	}

	{
		registerRequestIdParameter();
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final Integer requestId = readRequestId(parameters);
		if (requestId == null) {
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = get(PATH + "/" + requestId);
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
			for (final Map.Entry<String, String> field : FIELDS.entrySet()) {
				final String value = JsonUtil.getString(json, field.getKey());
				if (!StringUtils.isBlank(value)) {
					log.info(field.getValue() + ": " + value);
				}
			}
			for (final String line : describeSteps(json)) {
				log.info(line);
			}
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | ClassCastException
				| NumberFormatException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "get";
	}

	@Override
	public String getCommandDescription() {
		return "Show an approval request and its approval steps.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Prints what the request is for, the approvals given so far, and the next "
				+ "step with its partitions and the properties they ask for, which is what 'approval process "
				+ "--partitionsfile' needs. EJBCA answers 404 both when the request does not exist and when you are not "
				+ "allowed to see it. Add --json for EJBCA's raw response.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
