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
package com.keyfactor.ejbca.client.ssh;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Gets the public key of an SSH CA in OpenSSH format, through /v1/ssh/{ca_name}/pubkey.
 */
public class SshPublicKeyCommand extends SshCommandBase {

	private static final Logger log = Logger.getLogger(SshPublicKeyCommand.class);

	private static final int INTERNAL_SERVER_ERROR = 500;

	{
		registerMandatoryArgument(CA_ARG, "CA name", "Name of the SSH CA. The name is case sensitive.");
		registerOutParameter("File to write the public key to.");
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String caName = parameters.get(CA_ARG);
		if (StringUtils.isBlank(caName)) {
			log.error(CA_ARG + " can not be blank.");
			return CommandResult.CLI_FAILURE;
		}
		if (!checkOutFile(parameters)) {
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = get(PATH + "/" + encodePathSegment(caName) + "/pubkey");
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			final CommandResult result = reportFailure(response);
			if (response.getStatusCode() == INTERNAL_SERVER_ERROR) {
				// EJBCA does not map the exception for a CA that is not an SSH CA, so it gives a generic 500
				log.error("Check that '" + caName + "' is an SSH CA.");
			}
			return result;
		}
		if (isJsonOutput()) {
			log.info(response.getBody());
			return CommandResult.SUCCESS;
		}
		final String publicKey;
		try {
			publicKey = JsonUtil.getString(response.getBodyAsJsonObject(), "response");
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException e) {
			log.error("Could not read the public key response: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (StringUtils.isBlank(publicKey)) {
			log.error("EJBCA's response does not contain a public key.");
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return writeLine(parameters, publicKey.trim(), "Public key of SSH CA '" + caName + "'");
	}

	@Override
	public String getMainCommand() {
		return "pubkey";
	}

	@Override
	public String getCommandDescription() {
		return "Get the public key of an SSH CA in OpenSSH format.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Use it as TrustedUserCAKeys in sshd_config, to trust user certificates, "
				+ "or in an @cert-authority line in known_hosts, to trust host certificates. EJBCA uses the CA name as "
				+ "the key's comment. EJBCA answers HTTP status 404 for an unknown CA." + ENTERPRISE_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
