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

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Prints the status of one approval request, through /v1/approval/{request_id}/status.
 */
public class ApprovalStatusCommand extends ApprovalCommandBase {

	private static final Logger log = Logger.getLogger(ApprovalStatusCommand.class);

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
			response = get(PATH + "/" + requestId + "/status");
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
			log.info("Approval request " + JsonUtil.getString(json, "request_id") + ": "
					+ JsonUtil.getString(json, "status"));
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "status";
	}

	@Override
	public String getCommandDescription() {
		return "Print the status of an approval request.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " The status is PENDING, APPROVED, REJECTED, EXPIRED, EXPIRED_AND_NOTIFIED, "
				+ "EXECUTED, EXECUTION_FAILED or EXECUTION_DENIED. The command exits with code 0 whatever the status is, "
				+ "since the request itself succeeded; scripts read the status from the output or from --json. EJBCA "
				+ "answers 404 both when the request does not exist and when you are not allowed to see it.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
