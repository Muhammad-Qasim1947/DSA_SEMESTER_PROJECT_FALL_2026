#include "Log_Entries.h"
#include "Filing.h"
#include "Allowed_IP.h"
#include "Signatures.h"
#include "ThreatTables.h"
#include "TriageReport.h"
#include <chrono>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
using namespace std;

// Helper: Count total nodes currently in Log_List
int countLogEntries(const Log_List &list)
{
    int total = 0;
    Log_Entry *curr = list.head;
    while (curr != nullptr)
    {
        total++;
        curr = curr->next;
    }
    return total;
}

// Helper: Count entries flagged with severity > 0 after Boyer-Moore scan
int countMaliciousEntries(const Log_List &list)
{
    int flagged = 0;
    Log_Entry *curr = list.head;
    while (curr != nullptr)
    {
        if (curr->severity > 0)
            flagged++;
        curr = curr->next;
    }
    return flagged;
}

// Helper: Stream the generated report file directly to the console
void displayReportOnConsole(const string &reportFile)
{
    ifstream inFile(reportFile);
    if (!inFile)
    {
        cout << "[Error] Could not read " << reportFile << " for console display.\n";
        return;
    }

    cout << "\n";
    string line;
    while (getline(inFile, line))
    {
        cout << line << '\n';
    }
    inFile.close();
}

// Helper: Brief visual pause so phase transitions read cleanly as a status screen
void pausePhase(int milliseconds = 350)
{
    cout.flush();
    this_thread::sleep_for(chrono::milliseconds(milliseconds));
}

void runTriagePipeline(const string &logFile,
                       const string &allowFile,
                       const string &sigFile,
                       const string &reportFile)
{
    Log_List l1;
    IP_Node *root = nullptr;
    RuleTable rules;

    cout << "\n====================================================================================\n";
    cout << "                           STARTING DFIR TRIAGE PIPELINE                            \n";
    cout << "====================================================================================\n";

    // --- PHASE 1: LOG INGESTION ---
    cout << "[Phase 1/5] Ingesting traffic logs from '" << logFile << "'... ";
    pausePhase();
    if (!PopulateList(logFile, l1))
    {
        cout << "FAILED!\n[Error] Could not open log file: " << logFile << "\n";
        return;
    }
    int totalIngested = countLogEntries(l1);
    cout << "DONE\n";
    cout << "            -> " << totalIngested << " log entries read into memory.\n\n";

    // --- PHASE 2: ALLOWLIST FILTERING (AVL TREE) ---
    cout << "[Phase 2/5] Building AVL allowlist from '" << allowFile << "' & filtering noise... ";
    pausePhase();
    if (!populate_IP_Tree(allowFile, root))
    {
        cout << "FAILED!\n[Error] Could not open allowlist file: " << allowFile << "\n";
        return;
    }
    removeAllowed(l1, root);
    free_IP_Tree(root);

    int remainingAfterFilter = countLogEntries(l1);
    int safeRemoved = totalIngested - remainingAfterFilter;
    cout << "DONE\n";
    cout << "            -> " << safeRemoved << " safe/allowlisted entries removed ("
         << remainingAfterFilter << " untrusted entries remaining).\n\n";

    // --- PHASE 3: DEEP PAYLOAD INSPECTION (BOYER-MOORE) ---
    cout << "[Phase 3/5] Loading signatures from '" << sigFile << "' & scanning payloads... ";
    pausePhase();
    if (!loadSignatures(sigFile, rules))
    {
        cout << "FAILED!\n[Error] Could not open signatures file: " << sigFile << "\n";
        return;
    }
    inspectPayloads(l1, rules);

    int maliciousCount = countMaliciousEntries(l1);
    int benignCount = remainingAfterFilter - maliciousCount;
    cout << "DONE\n";
    cout << "            -> " << rules.count << " signatures applied | "
         << maliciousCount << " malicious payloads flagged, "
         << benignCount << " benign entries.\n\n";

    // --- PHASE 4: BEHAVIORAL AGGREGATION (CHAINED HASH TABLES) ---
    cout << "[Phase 4/5] Aggregating exploit sources & volumetric flood targets... ";
    pausePhase();
    ExploitTable exploitTable;
    FloodTable floodTable;
    aggregateTraffic(l1, exploitTable, floodTable);
    cout << "DONE\n";
    cout << "            -> " << exploitTable.uniqueCount << " unique exploit source IPs and "
         << floodTable.uniqueCount << " unique destination targets tracked.\n\n";

    // --- PHASE 5: PRIORITY TRIAGE & CHRONOLOGICAL REPORT (MAX-HEAP + QUICK-SORT) ---
    cout << "[Phase 5/5] Extracting top threats (Max-Heap) & sorting timeline (Quick-Sort)... ";
    pausePhase();
    if (!generateIncidentReport(exploitTable, floodTable, reportFile, 10, 5, 5))
    {
        cout << "FAILED!\n[Error] Could not write report to: " << reportFile << "\n";
        return;
    }
    cout << "DONE\n";
    cout << "            -> Incident report written to '" << reportFile << "'.\n";

    // Display the complete generated report on the console
    displayReportOnConsole(reportFile);
}

int main()
{
    string allowFile = "txt_files/allowlist.txt";
    string sigFile = "txt_files/signatures.txt";
    string reportFile = "incident_report.txt";

    while (true)
    {
        cout << "\n====================================================================================\n";
        cout << "                    NETWORK DFIR LOG PARSER & THREAT TRIAGE ENGINE                  \n";
        cout << "====================================================================================\n";
        cout << "  Active Allowlist File : " << allowFile << "\n";
        cout << "  Active Signature File : " << sigFile << "\n";
        cout << "  Output Report File    : " << reportFile << "\n";
        cout << "------------------------------------------------------------------------------------\n";
        cout << "  1. Run Threat Triage Analysis\n";
        cout << "  2. Change Default Allowlist / Signature Files\n";
        cout << "  3. Exit\n";
        cout << "====================================================================================\n";
        cout << "Select an option (1-3): ";

        string choice;
        if (!getline(cin, choice))
            break;

        if (choice == "1")
        {
            cout << "\nEnter target log file path (e.g., txt_files/traffic_log.txt): ";
            string logFile;
            getline(cin, logFile);

            if (logFile.empty())
            {
                cout << "[Warning] Log file path cannot be empty.\n";
                continue;
            }

            cout << "\nCurrent Configuration:\n";
            cout << "  * Allowlist File : " << allowFile << "\n";
            cout << "  * Signature File : " << sigFile << "\n";
            cout << "Do you want to change either of these files before starting? (y/n): ";

            string changeChoice;
            getline(cin, changeChoice);

            if (changeChoice == "y" || changeChoice == "Y")
            {
                cout << "Enter new allowlist file path (press Enter to keep '" << allowFile << "'): ";
                string newAllow;
                getline(cin, newAllow);
                if (!newAllow.empty())
                    allowFile = newAllow;

                cout << "Enter new signature file path (press Enter to keep '" << sigFile << "'): ";
                string newSig;
                getline(cin, newSig);
                if (!newSig.empty())
                    sigFile = newSig;
            }

            runTriagePipeline(logFile, allowFile, sigFile, reportFile);
        }
        else if (choice == "2")
        {
            cout << "\nEnter new allowlist file path (press Enter to keep '" << allowFile << "'): ";
            string newAllow;
            getline(cin, newAllow);
            if (!newAllow.empty())
                allowFile = newAllow;

            cout << "Enter new signature file path (press Enter to keep '" << sigFile << "'): ";
            string newSig;
            getline(cin, newSig);
            if (!newSig.empty())
                sigFile = newSig;

            cout << "[Updated] Default configuration saved.\n";
        }
        else if (choice == "3")
        {
            cout << "Exiting Threat Triage Engine.\n";
            break;
        }
        else
        {
            cout << "[Invalid Option] Please enter 1, 2, or 3.\n";
        }
    }

    return 0;
}