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
import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyManagementException;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;

import org.apache.commons.io.IOUtils;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;

import com.keyfactor.util.Base64;

/**
 * Allows for the download of the latest CRL from a CA
 */

public class GetLatestCrlCommand extends CaCommandBase {

	private static final String COMMAND_URL_PREFIX = "/ejbca/ejbca-rest-api/v1/ca/";
	private static final String COMMAND_URL_POSTFIX = "/getLatestCrl";

	private static final Logger log = Logger.getLogger(GetLatestCrlCommand.class);

	private static final String ISSUER_DN_ARG = "--issuerdn";
	private static final String DELTA_ARG = "--delta";
	private static final String INDEX_ARG = "--index";

	{
		registerParameter(new Parameter(ISSUER_DN_ARG, "Issuer Dn", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "The Subject DN of the sought CA."));
		registerDestinationParameter();
		registerParameter(new Parameter(DELTA_ARG, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.FLAG, "Set this flag to retrieve the latest Delta CRL"));
		registerParameter(new Parameter(INDEX_ARG, "number", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "A CRL index for a partitioned CRL, if applicable"));
	}

	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		final String subjectDn = parameters.get(ISSUER_DN_ARG);
		String restUrl = "https://" + getHostname() +
                COMMAND_URL_PREFIX + URLEncoder.encode(subjectDn, StandardCharsets.UTF_8) + COMMAND_URL_POSTFIX;
		
		final boolean delta = parameters.containsKey(DELTA_ARG);
		
		final Integer partitionIndex;
		if (parameters.containsKey(INDEX_ARG)) {
			partitionIndex = Integer.valueOf(parameters.get(INDEX_ARG));
		} else {
			partitionIndex = null;
		}
		
		try {
			restUrl += "?deltaCrl=" + delta;
			if(partitionIndex != null) {
				restUrl += "crlPartitionIndex=" + partitionIndex;
			}		
			final HttpGet request = new HttpGet(restUrl);	
			try (CloseableHttpResponse response = performRESTAPIRequest(getSslContext(), request)) {
				final InputStream entityContent = response.getEntity().getContent();
				String responseString = IOUtils.toString(entityContent, StandardCharsets.UTF_8);
				switch (response.getStatusLine().getStatusCode()) {
				case 404:
					log.error("Return code was: 404: " + responseString);
					break;
				case 200:
				case 201:
					final JsonObject actualJsonObject = JsonUtil.parseObject(responseString);
					final String format = JsonUtil.getString(actualJsonObject, "response_format");
					final String crlString = JsonUtil.getString(actualJsonObject, "crl");
                    assert format != null;
                    if(format.equals("DER")) {
						// The issuer DN is user input, so writeToDestination makes it a safe file name inside the
						// destination directory
						final String crlFileName = subjectDn + ".crl";
						final File crlFile;
						try {
                            assert crlString != null;
							crlFile = writeToDestination(crlFileName, Base64.decode(crlString.getBytes()));
						} catch (IOException e) {
							getLogger().error(
									"Could not write to CRL file " + crlFileName + ". " + e.getMessage());
							return CommandResult.FUNCTIONAL_FAILURE;
						}
						getLogger().info("CRL written to file '" + crlFile + "'");
					} else {
						log.error("Unknown response format: " + format);
						return CommandResult.FUNCTIONAL_FAILURE;
					}
					
					break;
				default:
					log.error("Return code was: " + response.getStatusLine().getStatusCode() + ": " + responseString);
					break;
				}
			} catch (KeyManagementException | UnrecoverableKeyException | NoSuchAlgorithmException
					| KeyStoreException | JsonParseException e) {
				log.error("Could not perform request: " + e.getMessage());
				return CommandResult.FUNCTIONAL_FAILURE;
			} 
		} catch (IOException e) {
			throw new IllegalStateException("Unknown IOException was caught.", e);
		}

		return CommandResult.SUCCESS;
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
				+ "directory. " + SAFE_FILE_NAME_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}

}
