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
package com.keyfactor.ejbca.client.ca.management;

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

public class CreateCrlCommand extends CaCommandBase {

	private static final String COMMAND_PATH_PREFIX = "/v1/ca/";
	private static final String COMMAND_PATH_SUFFIX = "/createcrl";

	private static final Logger log = Logger.getLogger(CreateCrlCommand.class);

	private static final String ISSUER_DN_ARG = "--issuerdn";
	private static final String DELTA_ARG = "--delta";

	{
		registerMandatoryArgument(ISSUER_DN_ARG, "Issuer Dn", "The Subject DN of the sought CA.");
		registerFlag(DELTA_ARG, "Set this flag to create a Delta CRL");
	}

	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		final String subjectDn = parameters.get(ISSUER_DN_ARG);
		final boolean delta = parameters.containsKey(DELTA_ARG);
		final RestResponse response;
		try {
			response = post(COMMAND_PATH_PREFIX + encodePathSegment(subjectDn) + COMMAND_PATH_SUFFIX + "?deltacrl=" + delta,
					(JsonObject) null);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		try {
			final JsonObject json = response.getBodyAsJsonObject();
			if (!Boolean.TRUE.equals(JsonUtil.getBoolean(json, "all_success"))) {
				log.error("CRL could not be generated. See the EJBCA server log for more information.");
				return CommandResult.FUNCTIONAL_FAILURE;
			}
			log.info("Updated CRL for CA with Subject DN '" + JsonUtil.getString(json, "issuer_dn") + "'");
			final Long latestCrlVersion = JsonUtil.getLong(json, "latest_crl_version");
			if (latestCrlVersion != null) {
				log.info("Latest CRL Version: " + latestCrlVersion);
			}
			final Long latestDeltaCrlVersion = JsonUtil.getLong(json, "latest_delta_crl_version");
			if (latestDeltaCrlVersion != null && latestDeltaCrlVersion > 0) {
				log.info("Latest Delta CRL version: " + latestDeltaCrlVersion);
			}
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | NumberFormatException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription();
	}

	@Override
	public String getCommandDescription() {
		return "Create a CRL for a given CA.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}

	@Override
	public String getMainCommand() {
		return "createcrl";
	}

}
