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

import java.util.ArrayList;
import java.util.List;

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
 * Lists all available CAs
 */

public class ListCaCommand extends CaCommandBase {

	private static final String COMMAND_PATH = "/v1/ca";

	private static final Logger log = Logger.getLogger(ListCaCommand.class);
	
	private static final String ISSUER_DN_LABEL = "issuer_dn";
	private static final String IS_EXTERNAL_LABEL = "external";
	private static final String SUBJECT_DN_LABEL = "subject_dn";
	private static final String NAME_LABEL = "name";
	private static final String ID_LABEL = "id";
	private static final String EXPIRES_LABEL = "expiration_date";
	
	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		final RestResponse response;
		try {
			response = get(COMMAND_PATH);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		final List<String[]> caContents = new ArrayList<>();
		try {
			final JsonArray jsonArray = response.getBodyAsJsonObject().getAsJsonArray("certificate_authorities");
			if (jsonArray == null) {
				log.error("The response from EJBCA does not contain a list of CAs.");
				return CommandResult.FUNCTIONAL_FAILURE;
			}
			for (final JsonElement caElement : jsonArray) {
				final JsonObject caRow = caElement.getAsJsonObject();
				caContents.add(new String[] { JsonUtil.getString(caRow, NAME_LABEL),
						String.valueOf(JsonUtil.getLong(caRow, ID_LABEL)),
						String.valueOf(JsonUtil.getBoolean(caRow, IS_EXTERNAL_LABEL)),
						JsonUtil.getString(caRow, SUBJECT_DN_LABEL), JsonUtil.getString(caRow, ISSUER_DN_LABEL),
						JsonUtil.getString(caRow, EXPIRES_LABEL) });
			}
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | ClassCastException
				| NumberFormatException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		final StringBuilder stringBuilder = new StringBuilder();
		stringBuilder.append(bold("The following CAs are available in the current instance:\n"));
		stringBuilder.append(formatTable(1,
				new String[] { "Name:", "CA ID:", "External", "Subject DN:", "Issuer DN:", "Expires:" }, caContents));
		stringBuilder.append("\n");
		log.info(stringBuilder.toString());
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "listcas";
	}
	
	@Override
	public String getCommandDescription() {
		return "Lists all available CAs";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription();
	}

	@Override
	protected Logger getLogger() {
		return log;
	}

}
