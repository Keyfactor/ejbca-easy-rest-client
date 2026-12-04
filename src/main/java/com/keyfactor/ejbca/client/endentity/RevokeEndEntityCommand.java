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

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Revokes all certificates of an end entity, and optionally deletes it, through
 * /v1/endentity/{endentity_name}/revoke.
 */
public class RevokeEndEntityCommand extends EndEntityCommandBase {

	private static final Logger log = Logger.getLogger(RevokeEndEntityCommand.class);

	private static final String REASON_ARG = "--reason";
	private static final String DELETE_ARG = "--delete";

	private static final String DEFAULT_REASON = "UNSPECIFIED";

	/**
	 * The revocation reasons, with their RFC 5280 codes, named as in the 'revoke' command. NOT_REVOKED is left out:
	 * EJBCA's validator accepts its code, -1, but it is not a reason to revoke.
	 */
	static final Map<String, Integer> REASON_CODES = new LinkedHashMap<>();
	static {
		REASON_CODES.put("UNSPECIFIED", 0);
		REASON_CODES.put("KEY_COMPROMISE", 1);
		REASON_CODES.put("CA_COMPROMISE", 2);
		REASON_CODES.put("AFFILIATION_CHANGED", 3);
		REASON_CODES.put("SUPERSEDED", 4);
		REASON_CODES.put("CESSATION_OF_OPERATION", 5);
		REASON_CODES.put("CERTIFICATE_HOLD", 6);
		REASON_CODES.put("REMOVE_FROM_CRL", 8);
		REASON_CODES.put("PRIVILEGES_WITHDRAWN", 9);
		REASON_CODES.put("AA_COMPROMISE", 10);
	}

	{
		registerUsernameParameter();
		registerOptionalArgument(REASON_ARG, "reason", "Revocation reason, one of "
				+ String.join(", ", REASON_CODES.keySet()) + ". Default: " + DEFAULT_REASON);
		registerFlag(DELETE_ARG, "Set this flag to also delete the end entity. Its certificates are kept, revoked.");
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String username = readUsername(parameters);
		if (username == null) {
			return CommandResult.CLI_FAILURE;
		}
		final String reasonName = StringUtils.isBlank(parameters.get(REASON_ARG)) ? DEFAULT_REASON
				: parameters.get(REASON_ARG).trim().toUpperCase(Locale.ROOT);
		final Integer reasonCode = REASON_CODES.get(reasonName);
		if (reasonCode == null) {
			log.error(REASON_ARG + " must be one of " + String.join(", ", REASON_CODES.keySet()) + ", but was '"
					+ parameters.get(REASON_ARG) + "'.");
			return CommandResult.CLI_FAILURE;
		}
		final boolean delete = parameters.containsKey(DELETE_ARG);
		final JsonObject request = new JsonObject();
		request.addProperty("reason_code", reasonCode);
		request.addProperty("delete", delete);
		final RestResponse response;
		try {
			response = put(toEndEntityPath(username, "revoke"), request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!isDone(response)) {
			return reportNotDone(response);
		}
		// EJBCA also answers 200 for an end entity that is already revoked, and then keeps the earlier reason (found
		// in QA against EJBCA 9.10), so this says what was asked for rather than what changed
		log.info("EJBCA accepted the revocation of the certificates of end entity " + username + " with reason "
				+ reasonName + (delete ? ", and the delete of the end entity" : "") + ". If the end entity was already "
				+ "revoked, its certificates keep their earlier reason.");
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "revoke";
	}

	@Override
	public String getCommandDescription() {
		return "Revoke all certificates of an end entity, and optionally delete it.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Acts at once, without asking for confirmation. Revoking an end entity that "
				+ "is already revoked also succeeds. If revocation needs approval, prints the approval request ID; EJBCA revokes once it "
				+ "is approved. Requires EJBCA Enterprise.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
