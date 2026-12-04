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
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

import org.apache.http.entity.ContentType;
import org.apache.http.entity.mime.MultipartEntityBuilder;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Imports EJBCA configuration (ConfigDump): a directory written by <code>configdump export</code> through
 * /v1/configdump, or a zip file of YAML files through /v1/configdump/configdump.zip.
 */
public class ConfigDumpImportCommand extends ConfigDumpCommandBase {

	private static final Logger log = Logger.getLogger(ConfigDumpImportCommand.class);

	private static final String LOCATION_ARG = "--in";
	private static final String ZIP_ARG = "--zip";
	private static final String IGNORE_ERRORS_ARG = "--ignoreerrors";
	private static final String INITIALIZE_ARG = "--initialize";
	private static final String CONTINUE_ARG = "--continue";
	private static final String OVERWRITE_ARG = "--overwrite";
	private static final String RESOLVE_ARG = "--resolve";
	private static final String EXPAND_ARG = "--expand";

	/** EJBCA reads these as Java enum names, which are case-sensitive, so they are sent exactly like this. */
	private static final List<String> OVERWRITE_OPTIONS = List.of("abort", "skip", "yes");
	private static final List<String> RESOLVE_OPTIONS = List.of("abort", "skip", "useDefault");
	private static final String DEFAULT_OPTION = "abort";

	{
		registerOptionalArgument(LOCATION_ARG, "Directory", "Directory written by configdump export, with one "
				+ "directory per type. Present working directory will be used if neither this nor " + ZIP_ARG
				+ " is set.");
		registerOptionalArgument(ZIP_ARG, "file", "Import this zip file of YAML files instead, for example one written "
				+ "by configdump export " + ZIP_ARG + " or by EJBCA's own ConfigDump tool. Not with " + LOCATION_ARG + ".");
		registerFlag(IGNORE_ERRORS_ARG, "Add to warnings instead of aborting on errors. Default is false.");
		registerFlag(INITIALIZE_ARG, "Generate initial certificate for CAs on import. Default is false.");
		registerFlag(CONTINUE_ARG, "Continue on errors. Default is to abort.");
		registerOptionalArgument(OVERWRITE_ARG, "<value>", "How to handle already existing configuration. Options are "
				+ "'abort', 'skip' or 'yes', in any case. Default value is abort.");
		registerOptionalArgument(RESOLVE_ARG, "<value>", "How to resolve missing references. Options are 'abort', "
				+ "'skip' or 'useDefault', in any case. Default value is abort.");
		registerFlag(EXPAND_ARG, "Expand variables by replacing references in form ${VARIABLE_NAME} with values of "
				+ "matching environment variables on the EJBCA server, e.g. VARIABLE_NAME. Default is false.");
	}

	@Override
	public String getMainCommand() {
		return "import";
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String overwrite = readOption(parameters, OVERWRITE_ARG, OVERWRITE_OPTIONS);
		final String resolve = readOption(parameters, RESOLVE_ARG, RESOLVE_OPTIONS);
		if (overwrite == null || resolve == null) {
			return CommandResult.CLI_FAILURE;
		}
		final String zipFile = parameters.get(ZIP_ARG);
		if (zipFile != null && parameters.containsKey(LOCATION_ARG)) {
			log.error(ZIP_ARG + " can not be combined with " + LOCATION_ARG + ".");
			return CommandResult.CLI_FAILURE;
		}
		final boolean ignoreErrors = parameters.containsKey(IGNORE_ERRORS_ARG);
		final boolean initialize = parameters.containsKey(INITIALIZE_ARG);
		final boolean continueOnError = parameters.containsKey(CONTINUE_ARG);
		final RestResponse response;
		try {
			if (zipFile != null) {
				final byte[] zip = readZip(zipFile);
				if (zip == null) {
					return CommandResult.CLI_FAILURE;
				}
				// Every part is sent, with its default: EJBCA reads each part without checking that it is there.
				// expand is a query parameter on this endpoint too.
				final StringBuilder path = new StringBuilder(ZIP_PATH);
				appendFlag(path, "expand", parameters.containsKey(EXPAND_ARG));
				final MultipartEntityBuilder form = MultipartEntityBuilder.create()
						.addBinaryBody("zipfile", zip, ContentType.create("application/zip"), "configdump.zip")
						.addTextBody("ignoreerrors", Boolean.toString(ignoreErrors))
						.addTextBody("initialize", Boolean.toString(initialize))
						.addTextBody("continue", Boolean.toString(continueOnError))
						.addTextBody("overwrite", overwrite)
						.addTextBody("resolve", resolve);
				response = post(path.toString(), form);
			} else {
				final JsonObject dump = readDump(parameters.containsKey(LOCATION_ARG) ? parameters.get(LOCATION_ARG)
						: System.getProperty("user.dir"));
				if (dump == null) {
					return CommandResult.CLI_FAILURE;
				}
				final StringBuilder path = new StringBuilder(PATH);
				appendFlag(path, "ignoreerrors", ignoreErrors);
				appendFlag(path, "initialize", initialize);
				appendFlag(path, "continue", continueOnError);
				appendQuery(path, "overwrite", overwrite);
				appendQuery(path, "resolve", resolve);
				appendFlag(path, "expand", parameters.containsKey(EXPAND_ARG));
				response = post(path.toString(), dump);
			}
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportConfigdumpFailure(response);
		}
		// EJBCA answers 200 also when the import failed, with "success": false
		logConfigdumpResults(response);
		if (!isConfigdumpSuccess(response)) {
			log.error("ConfigDump import failed.");
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		log.info("ConfigDump import was successful.");
		return CommandResult.SUCCESS;
	}

	/**
	 * @return the option's value as EJBCA expects it, the default if it was not given, or null if it is not one of
	 *         <code>options</code> in any case (the error has been logged)
	 */
	private static String readOption(final ParameterContainer parameters, final String argument,
			final List<String> options) {
		if (!parameters.containsKey(argument)) {
			return DEFAULT_OPTION;
		}
		final String value = parameters.get(argument).trim();
		for (final String option : options) {
			if (option.equalsIgnoreCase(value)) {
				return option;
			}
		}
		log.error("'" + value + "' is not a valid option for " + argument + ". Options are " + String.join(", ", options)
				+ ".");
		return null;
	}

	/** @return the content of the zip file, or null if it can not be read (the error has been logged) */
	private static byte[] readZip(final String fileName) {
		try {
			return Files.readAllBytes(Path.of(fileName));
		} catch (NoSuchFileException e) {
			log.error("Zip file " + fileName + " was not found.");
		} catch (IOException e) {
			log.error("Zip file " + fileName + " can not be read: " + e.getMessage());
		}
		return null;
	}

	/**
	 * Reads a directory written by configdump export: one directory per type, holding one file per item, whose name
	 * without the extension is the item's name.
	 *
	 * @return the configuration as EJBCA's JSON import takes it, or null if it can not be read (the error has been
	 *         logged)
	 */
	static JsonObject readDump(final String sourceDirName) {
		final File source = new File(sourceDirName);
		if (!source.isDirectory() || !source.canRead()) {
			log.error("Directory " + sourceDirName + " was not a directory, or could not be read from.");
			return null;
		}
		final JsonObject dump = new JsonObject();
		// Hidden directories, such as .git, are not configuration types
		final File[] directories = source.listFiles(file -> file.isDirectory() && !file.getName().startsWith("."));
		if (directories == null) {
			log.error("Directory " + sourceDirName + " could not be read from.");
			return null;
		}
		Arrays.sort(directories, Comparator.comparing(File::getName));
		for (final File directory : directories) {
			final JsonObject items = new JsonObject();
			final File[] files = directory.listFiles(file -> file.isFile() && file.getName().endsWith(FILE_EXTENSION));
			if (files == null) {
				log.error("Directory " + directory + " could not be read from.");
				return null;
			}
			Arrays.sort(files, Comparator.comparing(File::getName));
			for (final File file : files) {
				final String name = file.getName().substring(0, file.getName().length() - FILE_EXTENSION.length());
				try {
					// Lenient, as Jackson was with unquoted member names, so files from older versions still import
					final JsonElement item = JsonParser.parseString(readText(file));
					if (item.isJsonNull() || item.isJsonPrimitive()) {
						throw new JsonParseException(item.isJsonNull() ? "the file is empty" : "not a JSON object");
					}
					items.add(name, item);
				} catch (IOException e) {
					log.error("Could not read file " + file.getAbsolutePath() + ": " + e.getMessage());
					return null;
				} catch (JsonParseException e) {
					log.error("File " + file.getAbsolutePath() + " does not hold JSON as written by configdump export: "
							+ e.getMessage() + ". Use " + ZIP_ARG + " for YAML files.");
					return null;
				}
			}
			dump.add(directory.getName(), items);
		}
		return dump;
	}

	/**
	 * Reads a file as UTF-8, which configdump export writes. Versions before 2.7.0 wrote the platform's charset, such
	 * as windows-1252 on Windows with Java 17, so a file that is not valid UTF-8 is read in that charset instead.
	 */
	private static String readText(final File file) throws IOException {
		final byte[] content = Files.readAllBytes(file.toPath());
		try {
			return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
					.onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(content)).toString();
		} catch (CharacterCodingException e) {
			final Charset nativeCharset = nativeCharset();
			if (nativeCharset.equals(StandardCharsets.UTF_8)) {
				throw new IOException("the file is not UTF-8", e);
			}
			log.warn("Warning: " + file + " is not UTF-8, so it was read as " + nativeCharset + ".");
			return new String(content, nativeCharset);
		}
	}

	/** @return the platform's charset, which Java 17 used by default for files */
	private static Charset nativeCharset() {
		try {
			return Charset.forName(System.getProperty("native.encoding", Charset.defaultCharset().name()));
		} catch (IllegalArgumentException e) {
			return Charset.defaultCharset();
		}
	}

	@Override
	public String getCommandDescription() {
		return "Import EJBCA configuration (ConfigDump) from a directory or a zip file.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " " + LOCATION_ARG + " takes a directory written by configdump export, whose "
				+ "files hold JSON under a .yaml name; it does not read the YAML files of EJBCA's own ConfigDump tool. "
				+ "Directories whose names start with a dot, such as .git, are skipped. Use " + ZIP_ARG + " for a zip file of YAML files. EJBCA first checks the import without saving "
				+ "anything; with the default " + OVERWRITE_ARG + " abort and " + RESOLVE_ARG + " abort, an existing "
				+ "item or a missing reference fails the import before anything is changed. The command fails if EJBCA "
				+ "reports that the import failed." + ENTERPRISE_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
