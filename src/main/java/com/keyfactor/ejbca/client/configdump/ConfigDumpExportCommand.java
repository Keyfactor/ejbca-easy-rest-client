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
package com.keyfactor.ejbca.client.configdump;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Exports the EJBCA configuration: all of it, or one type or item, as a directory of files through /v1/configdump,
 * /v1/configdump/{type} and /v1/configdump/{type}/{setting}, or as a zip file through /v1/configdump/configdump.zip.
 */
public class ConfigDumpExportCommand extends ConfigDumpCommandBase {

	private static final Logger log = Logger.getLogger(ConfigDumpExportCommand.class);

	private static final String LOCATION_ARG = "--out";
	private static final String IGNORE_ERRORS_ARG = "--ignoreerrors";
	private static final String DEFAULTS_ARG = "--defaults";
	private static final String EXTERNAL_CAS_ARG = "--externalcas";
	private static final String EXPORT_CAS_FOR_PEER_IMPORT_ARG = "--exportCasForPeerImport";
	private static final String INCLUDE_ARG = "--include";
	private static final String EXCLUDE_ARG = "--exclude";
	private static final String TYPE_ARG = "--type";
	private static final String SETTING_ARG = "--setting";
	private static final String ZIP_ARG = "--zip";

	private static final int NOT_FOUND = 404;

	/** The types of EJBCA 9.10, from its ConfigdumpRestResource. */
	private static final String TYPES_HELP = "Supported types are: ACMECONFIG/acme-config, "
			+ "AUTOENROLLMENTCONFIG/autoenrollment-config, CA/certification-authorities, CRYPTOTOKEN/crypto-tokens, "
			+ "PUBLISHER/publishers, APPROVALPROFILE/approval-profiles, CERTPROFILE/certificate-profiles, "
			+ "EEPROFILE/end-entity-profiles, EEPROFILECONFIG/global-endentityprofile-configuration, SERVICE/services, "
			+ "ROLE/admin-roles, KEYBINDING/internal-key-bindings, ADMINPREFS/admin-preferences, "
			+ "OCSPCONFIG/ocsp-configuration, PEERCONNECTOR/peer-connectors, SCEPCONFIG/scep-config, CMPCONFIG/cmp-config, "
			+ "ESTCONFIG/est-config, VALIDATOR/validators, CTLOG/ct-logs, CTCONFIG/global-ct-configuration, "
			+ "EXTENDEDKEYUSAGE/extended-key-usage, CERTEXTENSION/custom-certificate-extensions, "
			+ "OAUTHKEY/trusted-oauth-providers, AVAILABLEPROTOCOLS/available-protocols, "
			+ "EXTERNALACCOUNTBINDING/external-account-bindings, GLOBALCESECORECONFIG/global-cesecore-configuration, "
			+ "OAUTH/allowed-oauth-hostnames, CACONFIG/global-ca-configuration, GLOBALCONFIG/global-configuration, "
			+ "AUDITLOGARCHIVAL/audit-log-archival. Other EJBCA versions may have more or fewer; EJBCA's error for an "
			+ "unknown type lists them.";

	/** Pretty-prints the files. HTML escaping is off, so characters such as = and &lt; are written as they are. */
	private static final Gson PRETTY_PRINTER = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

	{
		registerOptionalArgument(LOCATION_ARG, "Directory", "Directory in which to place the exported files, one "
				+ "directory per type. Present working directory will be used if not set.");
		registerFlag(IGNORE_ERRORS_ARG, "Print a warning instead of aborting on errors. Default is false.");
		registerFlag(DEFAULTS_ARG, "Also include fields having the default value. Default is false.");
		registerFlag(EXTERNAL_CAS_ARG, "Enables export of external CAs (i.e. CAs where there's only a certificate and "
				+ "nothing else). Default is false. Always on with " + SETTING_ARG + ".");
		registerFlag(EXPORT_CAS_FOR_PEER_IMPORT_ARG,
				"Export CAs so that they can be imported in a peer. Default is false. Not with " + TYPE_ARG + ".");
		registerOptionalArgument(INCLUDE_ARG, "Semicolon separated list", "Names of items/types to include in the "
				+ "export. The syntax is identical to that of exclude. For items of types that aren't listed, everything "
				+ "is included. Not with " + TYPE_ARG + ".");
		registerOptionalArgument(EXCLUDE_ARG, "Semicolon separated list", "Names of items/types to exclude in the "
				+ "export, separated by semicolon. Type and name is separated by a colon, and wildcards \"*\" are "
				+ "allowed. Both are case-insensitive. E.g. \"*:Example CA;cryptotoken:Example*\". Not with " + TYPE_ARG
				+ ". " + TYPES_HELP);
		registerOptionalArgument(TYPE_ARG, "type", "Export only this type, by name (CA, CERTPROFILE) or directory "
				+ "(certification-authorities), in any case. See " + EXCLUDE_ARG + " for the types.");
		registerOptionalArgument(SETTING_ARG, "name", "With " + TYPE_ARG + ", export only the item with this name. "
				+ "Case-insensitive, and * is a wildcard. A name with a ; can not be exported.");
		registerOptionalArgument(ZIP_ARG, "file", "Write the export to this zip file of YAML files instead of a "
				+ "directory. The file is readable only by its owner. Not with " + LOCATION_ARG + " or " + TYPE_ARG + ".");
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String type = parameters.get(TYPE_ARG);
		final String setting = parameters.get(SETTING_ARG);
		final String zipFile = parameters.get(ZIP_ARG);
		if (!checkOptions(parameters, type, setting, zipFile)) {
			return CommandResult.CLI_FAILURE;
		}
		File destination = null;
		if (zipFile == null && !isJsonOutput()) {
			final String destinationDirName = parameters.containsKey(LOCATION_ARG) ? parameters.get(LOCATION_ARG)
					: System.getProperty("user.dir");
			destination = new File(destinationDirName);
			if (!destination.isDirectory() || !destination.canWrite()) {
				log.error("Directory " + destinationDirName + " was not a directory, or could not be written to.");
				return CommandResult.CLI_FAILURE;
			}
		}
		if (zipFile != null && !checkZipTarget(Path.of(zipFile))) {
			return CommandResult.CLI_FAILURE;
		}
		final String path = buildPath(parameters, type, setting, zipFile != null);
		final RestResponse response;
		try {
			response = get(path);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			if (type != null && response.getStatusCode() == NOT_FOUND && response.getBody().isBlank()) {
				// EJBCA answers an unknown type or setting the same way as a server without the endpoint
				log.error("Unknown type or setting, or this EJBCA has no configdump (EJBCA Enterprise only).");
				return CommandResult.FUNCTIONAL_FAILURE;
			}
			return reportConfigdumpFailure(response);
		}
		if (zipFile != null) {
			return writeZip(zipFile, response.getBodyBytes());
		}
		if (isJsonOutput()) {
			log.info(response.getBody());
			return CommandResult.SUCCESS;
		}
		return writeDump(response, destination);
	}

	/**
	 * Checks the options that can not be combined.
	 *
	 * @return false if they can not (the error has been logged)
	 */
	private boolean checkOptions(final ParameterContainer parameters, final String type, final String setting,
			final String zipFile) {
		if (setting != null && type == null) {
			log.error(SETTING_ARG + " requires " + TYPE_ARG + ".");
			return false;
		}
		if (type != null) {
			if (StringUtils.isBlank(type) || (setting != null && StringUtils.isBlank(setting))) {
				log.error(TYPE_ARG + " and " + SETTING_ARG + " can not be blank.");
				return false;
			}
			for (final String argument : new String[] { INCLUDE_ARG, EXCLUDE_ARG, EXPORT_CAS_FOR_PEER_IMPORT_ARG }) {
				if (parameters.containsKey(argument)) {
					log.error(argument + " can not be combined with " + TYPE_ARG + ".");
					return false;
				}
			}
			if (setting != null && parameters.containsKey(EXTERNAL_CAS_ARG)) {
				log.error(EXTERNAL_CAS_ARG + " can not be combined with " + SETTING_ARG
						+ ", which always includes external CAs.");
				return false;
			}
		}
		if (zipFile != null) {
			if (StringUtils.isBlank(zipFile)) {
				log.error(ZIP_ARG + " can not be blank.");
				return false;
			}
			for (final String argument : new String[] { LOCATION_ARG, TYPE_ARG }) {
				if (parameters.containsKey(argument)) {
					log.error(ZIP_ARG + " can not be combined with " + argument + ".");
					return false;
				}
			}
			if (isJsonOutput()) {
				log.error(ZIP_ARG + " can not be combined with --json.");
				return false;
			}
		}
		if (isJsonOutput() && parameters.containsKey(LOCATION_ARG)) {
			log.error(LOCATION_ARG + " can not be combined with --json, which prints the export instead.");
			return false;
		}
		return true;
	}

	private static String buildPath(final ParameterContainer parameters, final String type, final String setting,
			final boolean zip) {
		final StringBuilder path = new StringBuilder();
		if (zip) {
			path.append(ZIP_PATH);
		} else if (type == null) {
			path.append(PATH);
		} else {
			path.append(PATH).append('/').append(encodePathSegment(normalizeType(type)));
			if (setting != null) {
				path.append('/').append(encodePathSegment(setting));
			}
		}
		appendFlag(path, "ignoreerrors", parameters.containsKey(IGNORE_ERRORS_ARG));
		appendFlag(path, "defaults", parameters.containsKey(DEFAULTS_ARG));
		appendFlag(path, "externalcas", parameters.containsKey(EXTERNAL_CAS_ARG));
		appendFlag(path, "exportCasForPeerImport", parameters.containsKey(EXPORT_CAS_FOR_PEER_IMPORT_ARG));
		if (parameters.containsKey(INCLUDE_ARG)) {
			appendQuery(path, "include", parameters.get(INCLUDE_ARG));
		}
		if (parameters.containsKey(EXCLUDE_ARG)) {
			appendQuery(path, "exclude", parameters.get(EXCLUDE_ARG));
		}
		return path.toString();
	}

	/**
	 * EJBCA matches a type by its name in upper case (CERTPROFILE) or its directory name in lower case
	 * (certificate-profiles), both case-sensitively. Directory names, and only they, contain a '-'.
	 */
	static String normalizeType(final String type) {
		final String trimmed = type.trim();
		return trimmed.contains("-") ? trimmed.toLowerCase(Locale.ROOT) : trimmed.toUpperCase(Locale.ROOT);
	}

	/**
	 * Checked before the request, so a large export is not downloaded for nothing.
	 *
	 * @return false if the zip file can not be written there (the error has been logged)
	 */
	private static boolean checkZipTarget(final Path file) {
		if (Files.isDirectory(file)) {
			log.error(ZIP_ARG + " " + file + " is a directory. Give the name of the zip file to write.");
			return false;
		}
		final Path directory = file.toAbsolutePath().getParent();
		if (directory == null || !Files.isDirectory(directory) || !Files.isWritable(directory)) {
			log.error("Directory " + directory + " for " + ZIP_ARG + " was not a directory, or could not be written to.");
			return false;
		}
		return true;
	}

	private CommandResult writeZip(final String fileName, final byte[] content) {
		try {
			// Owner-only: a configuration export can hold sensitive settings
			writeSecretFile(Path.of(fileName), content);
		} catch (IOException e) {
			log.error("Could not write " + fileName + ": " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		log.info("Configuration exported to " + fileName + ".");
		return CommandResult.SUCCESS;
	}

	/**
	 * Writes one directory per type, and in it one file per item. Every name is checked before anything is written, so
	 * a name that can not be written leaves no partial export behind.
	 */
	private CommandResult writeDump(final RestResponse response, final File destination) {
		final JsonObject dump;
		try {
			dump = response.getBodyAsJsonObject();
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException e) {
			log.error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		final Map<String, JsonObject> types = new LinkedHashMap<>();
		try {
			checkNames(dump.keySet());
			for (final Map.Entry<String, JsonElement> type : dump.entrySet()) {
				if (!type.getValue().isJsonObject()) {
					log.error("Could not read the response from EJBCA: " + type.getKey() + " is not a JSON object.");
					return CommandResult.FUNCTIONAL_FAILURE;
				}
				final JsonObject items = type.getValue().getAsJsonObject();
				if (!items.isEmpty()) {
					checkNames(items.keySet());
					types.put(type.getKey(), items);
				}
			}
		} catch (IllegalArgumentException e) {
			log.error(e.getMessage() + " Use " + ZIP_ARG + " to export it.");
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		int count = 0;
		try {
			for (final Map.Entry<String, JsonObject> type : types.entrySet()) {
				final File directory = new File(destination, type.getKey());
				if (!directory.isDirectory() && !directory.mkdir()) {
					log.error("Could not create directory " + directory + ", cannot continue with dump.");
					return CommandResult.FUNCTIONAL_FAILURE;
				}
				final Set<String> written = new HashSet<>();
				for (final Map.Entry<String, JsonElement> item : type.getValue().entrySet()) {
					final String fileName = item.getKey() + FILE_EXTENSION;
					Files.writeString(new File(directory, fileName).toPath(),
							PRETTY_PRINTER.toJson(item.getValue()) + System.lineSeparator(), StandardCharsets.UTF_8);
					written.add(fileName);
					count++;
				}
				warnAboutOtherFiles(directory, written);
			}
		} catch (IOException e) {
			log.error("Could not write the export: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		log.info("Exported " + count + " item(s) to " + destination + ".");
		return CommandResult.SUCCESS;
	}

	/**
	 * Checks that every name can be used as a file name, and that no two names differ only in case, since they would
	 * be written to the same file on a case-insensitive file system such as those of macOS and Windows.
	 *
	 * @throws IllegalArgumentException if they can not
	 */
	static void checkNames(final Set<String> names) {
		final Map<String, String> byLowerCase = new HashMap<>();
		for (final String name : names) {
			checkFileName(name);
			final String other = byLowerCase.put(name.toLowerCase(Locale.ROOT), name);
			if (other != null) {
				throw new IllegalArgumentException("The names '" + other + "' and '" + name
						+ "' differ only in case, so they can not both be written as files.");
			}
		}
	}

	/**
	 * Warns about files from an earlier export that are not part of this one, such as items that have since been
	 * deleted, since importing the directory would bring them back. They are left in place.
	 */
	private static void warnAboutOtherFiles(final File directory, final Set<String> written) {
		final File[] files = directory.listFiles(file -> file.isFile() && file.getName().endsWith(FILE_EXTENSION));
		if (files == null) {
			return;
		}
		Arrays.sort(files, Comparator.comparing(File::getName));
		for (final File file : files) {
			if (!written.contains(file.getName())) {
				log.warn("Warning: " + file + " is not part of this export and was left in place. Importing the "
						+ "directory would import it too; remove it if the item no longer exists.");
			}
		}
	}

	/**
	 * The file names are the names of the items, which import reads back, so they are not changed. A name that would
	 * write outside its directory is refused instead.
	 *
	 * @throws IllegalArgumentException if the name can not be used as a file name
	 */
	static String checkFileName(final String name) {
		if (name.isBlank() || name.equals(".") || name.equals("..") || name.contains("/") || name.contains("\\")
				|| name.indexOf('\0') >= 0) {
			throw new IllegalArgumentException("The item name '" + name + "' can not be used as a file name.");
		}
		return name;
	}

	@Override
	public String getMainCommand() {
		return "export";
	}

	@Override
	public String getCommandDescription() {
		return "Export the EJBCA configuration (ConfigDump), as a directory of files or a zip file.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " By default the whole configuration is exported to one directory per type, "
				+ "with one file per item. The files hold JSON, under a .yaml name, and can be imported with "
				+ "configdump import. Use " + TYPE_ARG + " and " + SETTING_ARG + " to export one type or item, or "
				+ ZIP_ARG + " for a zip file of YAML files as EJBCA's own ConfigDump tool writes them. An unknown type or "
				+ "setting gives HTTP status 404." + ENTERPRISE_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
