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

import java.io.File;
import java.io.IOException;
import java.util.Base64;

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Allows for the download of the latest CRL from a CA
 */

public class GetLatestCrlCommand extends CaCommandBase {

	private static final String COMMAND_PATH_PREFIX = "/v1/ca/";
	private static final String COMMAND_PATH_SUFFIX = "/getLatestCrl";

	private static final Logger log = Logger.getLogger(GetLatestCrlCommand.class);

	private static final String ISSUER_DN_ARG = "--issuerdn";
	private static final String DELTA_ARG = "--delta";
	private static final String INDEX_ARG = "--index";

	{
		registerMandatoryArgument(ISSUER_DN_ARG, "Issuer Dn", "The Subject DN of the sought CA.");
		registerDestinationParameter();
		registerFlag(DELTA_ARG, "Set this flag to retrieve the latest Delta CRL");
		registerOptionalArgument(INDEX_ARG, "number", "A CRL index for a partitioned CRL, if applicable");
	}

	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		final String subjectDn = parameters.get(ISSUER_DN_ARG);
		final boolean delta = parameters.containsKey(DELTA_ARG);
		final StringBuilder path = new StringBuilder(COMMAND_PATH_PREFIX).append(encodePathSegment(subjectDn))
				.append(COMMAND_PATH_SUFFIX).append("?deltaCrl=").append(delta);
		int partitionIndex = 0;
		if (parameters.containsKey(INDEX_ARG)) {
			final String index = parameters.get(INDEX_ARG);
			try {
				partitionIndex = Integer.parseInt(index.trim());
			} catch (NumberFormatException e) {
				partitionIndex = -1;
			}
			if (partitionIndex < 0) {
				log.error(INDEX_ARG + " must be a whole number, 0 or higher, but was '" + index + "'.");
				return CommandResult.CLI_FAILURE;
			}
			path.append("&crlPartitionIndex=").append(partitionIndex);
		}
		final RestResponse response;
		try {
			response = get(path.toString());
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		final byte[] crl;
		try {
			final JsonObject json = response.getBodyAsJsonObject();
			final String encodedCrl = JsonUtil.getString(json, "crl");
			if (encodedCrl == null) {
				// EJBCA answers 200 without a CRL for a CA it does not know, and for one that has not issued a CRL
				log.error("EJBCA returned no CRL for '" + subjectDn + "'. Either there is no CA with that subject DN, "
						+ "or it has not issued such a CRL yet.");
				return CommandResult.FUNCTIONAL_FAILURE;
			}
			final String format = JsonUtil.getString(json, "response_format");
			if (!"DER".equals(format)) {
				log.error("Unknown response format: " + format);
				return CommandResult.FUNCTIONAL_FAILURE;
			}
			// Line breaks are allowed, anything else that is not Base64 is an error
			crl = Base64.getDecoder().decode(encodedCrl.replaceAll("\\s", ""));
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException
				| IllegalArgumentException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		// The issuer DN is user input, so writeToDestination makes it a safe file name inside the destination
		// directory
		final String crlFileName = toCrlFileName(subjectDn, partitionIndex, delta);
		final File crlFile;
		try {
			crlFile = writeToDestination(crlFileName, crl);
		} catch (IOException e) {
			log.error("Could not write to CRL file " + crlFileName + ". " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		log.info("CRL written to file '" + crlFile + "'");
		return CommandResult.SUCCESS;
	}

	/**
	 * Names the file after the CRL it holds, so that the partitions and the delta CRL of a CA do not overwrite each
	 * other. Index 0 is EJBCA's "no partition".
	 */
	static String toCrlFileName(final String issuerDn, final int partitionIndex, final boolean delta) {
		return issuerDn + (partitionIndex > 0 ? "_partition" + partitionIndex : "") + (delta ? "_delta" : "") + ".crl";
	}

	@Override
	public String getMainCommand() {
		return "downloadcrl";
	}

	@Override
	public String getCommandDescription() {
		return "Download the latest CRL of a given CA.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " The CRL is written in DER format to <issuer DN>.crl in the destination "
				+ "directory. With " + INDEX_ARG + " above 0 the name ends in _partition<index>.crl, and with " + DELTA_ARG
				+ " in _delta.crl. " + SAFE_FILE_NAME_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}

}
