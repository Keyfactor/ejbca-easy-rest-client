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
package com.keyfactor.ejbca.client.stress;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Consumer;

import org.apache.log4j.Logger;

/**
 * Counts the failed requests of a stress test by category, such as an HTTP status, and keeps only the first few
 * messages. Failures are logged at most once per category and interval: when the server starts failing under load,
 * logging every failure on the console would slow every worker down and change the load being measured.
 */
final class FailureTracker {

	static final int DEFAULT_MAX_SAMPLES = 100;
	static final long DEFAULT_LOG_INTERVAL_MILLIS = 5000;

	private static final class Category {
		private final LongAdder count = new LongAdder();
		private final AtomicLong nextLogNanos = new AtomicLong(System.nanoTime());
		// Not derived from the count: other threads can fail in the same category before the first one logs
		private final AtomicBoolean logged = new AtomicBoolean();
	}

	private final Logger log;
	private final int maxSamples;
	private final long logIntervalNanos;
	private final Map<String, Category> categories = new ConcurrentHashMap<>();
	private final LongAdder total = new LongAdder();
	private final AtomicInteger sampleCount = new AtomicInteger();
	private final ConcurrentLinkedQueue<String> samples = new ConcurrentLinkedQueue<>();

	FailureTracker(final Logger log) {
		this(log, DEFAULT_MAX_SAMPLES, DEFAULT_LOG_INTERVAL_MILLIS);
	}

	FailureTracker(final Logger log, final int maxSamples, final long logIntervalMillis) {
		this.log = log;
		this.maxSamples = maxSamples;
		this.logIntervalNanos = TimeUnit.MILLISECONDS.toNanos(logIntervalMillis);
	}

	/**
	 * Records a failure.
	 *
	 * @param category what kind of failure it was, for example "HTTP 500"
	 * @param message the full description, kept only for the first failures and logged only now and then
	 */
	void record(final String category, final String message) {
		total.increment();
		final Category counter = categories.computeIfAbsent(category, key -> new Category());
		counter.count.increment();
		if (sampleCount.get() < maxSamples && sampleCount.getAndIncrement() < maxSamples) {
			samples.add(message);
		}
		final long now = System.nanoTime();
		final long next = counter.nextLogNanos.get();
		if (now - next >= 0 && counter.nextLogNanos.compareAndSet(next, now + logIntervalNanos)) {
			final String count = category + ": " + counter.count.sum() + " so far";
			log.error(message + (counter.logged.getAndSet(true)
					? " [" + count + "]"
					: " [" + count + "; further failures like this are logged at most every "
							+ TimeUnit.NANOSECONDS.toSeconds(logIntervalNanos) + " s]"));
		}
	}

	/** @return the number of failures recorded */
	long getTotal() {
		return total.sum();
	}

	/** @return the number of failures per category, most frequent first */
	Map<String, Long> getCountsByCategory() {
		final Map<String, Long> counts = new LinkedHashMap<>();
		categories.entrySet().stream()
				.map(entry -> Map.entry(entry.getKey(), entry.getValue().count.sum()))
				.sorted(Map.Entry.<String, Long>comparingByValue(Comparator.reverseOrder())
						.thenComparing(Map.Entry.comparingByKey()))
				.forEach(entry -> counts.put(entry.getKey(), entry.getValue()));
		return counts;
	}

	/** @return the messages of the first failures, at most the maximum number of samples */
	List<String> getSamples() {
		return new ArrayList<>(samples);
	}

	/**
	 * Prints the failure counts per category and the kept messages, if there were any failures.
	 *
	 * @param out where each line goes, normally the logger; System.out in a shutdown hook, where logging may already
	 *            have stopped
	 */
	void report(final String heading, final Consumer<String> out) {
		if (getTotal() == 0) {
			return;
		}
		out.accept("");
		out.accept(heading + ": " + getTotal());
		getCountsByCategory().forEach((category, count) -> out.accept("  " + category + ": " + count));
		final List<String> kept = getSamples();
		out.accept(kept.size() < getTotal() ? "The first " + kept.size() + " failures:" : "Failures:");
		kept.forEach(message -> out.accept("  " + message));
	}
}
