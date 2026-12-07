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

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Connects to the /v2/certificate/count endpoint
 */

public class CountCertificatesCommand extends CertificateCommandBase {

	private static final String COMMAND_PATH = V2_PATH + "/count";

	private static final Logger log = Logger.getLogger(CountCertificatesCommand.class);
	
	private static final String ACTIVE_ARG = "--onlyActive";

	{
		registerParameter(new Parameter(ACTIVE_ARG, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.FLAG, "Set this flag to restrict the count to only active certificates."));
	}

	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		final boolean onlyActive = parameters.containsKey(ACTIVE_ARG);
		final RestResponse response;
		try {
			response = get(COMMAND_PATH + "?isActive=" + onlyActive);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		try {
			final Long count = JsonUtil.getLong(response.getBodyAsJsonObject(), "count");
			if (count == null) {
				log.error("The response from EJBCA does not contain a count.");
				return CommandResult.FUNCTIONAL_FAILURE;
			}
			log.info("Current database contains " + count + (onlyActive ? " active" : "") + " certificates.");
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | NumberFormatException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	@Override
	public String getCommandDescription() {
		return "Returns a count of all certificates in the database.";
	}

	@Override
	public String getFullHelpText() {
        return getCommandDescription() + "\n\n" + "Can be restricted to showing only active certificates with the --onlyActive flag";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
	
	@Override
	public String getMainCommand() {
		return "count";
	}

}
