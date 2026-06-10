========================================================================
                      SENTINEL IDS - DOCUMENTATION
========================================================================
Product Name  : Sentinel AI-Powered Network Intrusion Detection System
Target OS     : Windows 10 / 11 (64-bit)
Language Stack: Python 3.10.x
Model Engine  : TensorFlow (Hybrid 1D-CNN + LSTM Neural Network)
========================================================================

This README file provides comprehensive step-by-step instructions on how 
to configure the host environment and install the exact runtime libraries 
required to run this Intrusion Detection System.

------------------------------------------------------------------------
1. MANDATORY HARDWARE PREREQUISITES (WINDOWS ONLY)
------------------------------------------------------------------------
Because this application sniffs real-time raw frames directly off your 
physical network interface card, Windows requires an underlying hardware 
kernel driver to process the packets before Python can see them.

* Npcap Driver Installation:
  1. Download the latest Npcap installer from: https://npcap.com/
  2. Run the installer as an Administrator.
  3. CRITICAL STEP: During installation, you MUST check the box that says:
     "Install Npcap in WinPcap API-compatible Mode".
  4. Complete the wizard and restart your computer if prompted.

------------------------------------------------------------------------
2. SYSTEM PATH ENVIRONMENT CONFIGURATION
------------------------------------------------------------------------
Ensure Python 3.10 is clean-installed via the official executable. 
When installing, verify that the option "Add Python.exe to PATH" is 
fully checked. 

To verify your installation before installing libraries, open your 
Command Prompt (cmd) and verify the version returns successfully:
    python --version

------------------------------------------------------------------------
3. REQUIRED PACKAGES & AUTOMATED INSTALLATION COMMAND
------------------------------------------------------------------------
Open your Command Prompt (cmd) or Visual Studio Code integrated terminal 
and execute the following block command to install all deep learning, 
packet manipulation, and interface engine dependencies simultaneously:

pip install tensorflow==2.10.0 scapy numpy pandas customtkinter matplotlib

------------------------------------------------------------------------
4. LIBRARY ROLES & DEPENDENCY BREAKDOWN
------------------------------------------------------------------------
* tensorflow (v2.10.0)
  Loads your trained 'ai_model.h5' structural matrix file into active 
  memory and processes the low-latency mathematical predictions.

* scapy
  Acts as the raw socket binder. It reaches down into your Npcap network 
  driver to capture live incoming traffic streams via its sniffing loop.

* customtkinter
  Provides the modern dark-themed graphical dashboard, slider widgets, 
  and asynchronous event threads for real-time visualization.

* pandas & numpy
  Transforms unstructured packet records into structured numeric arrays, 
  executes Min-Max data normalization, and maintains the 20-packet 
  sliding inference window.

* matplotlib
  Feeds real-time mathematical statistics directly into data graph 
  canvas panels embedded inside your live monitor GUI window.

------------------------------------------------------------------------
5. HOW TO RUN THE APPLICATION
------------------------------------------------------------------------
1. Extract your project files completely into a dedicated folder.
2. Open the folder workspace within Visual Studio Code.
3. Launch an internal terminal session inside VS Code.
4. IMPORTANT: Your terminal or command prompt MUST be running with 
   ADMINISTRATOR PRIVILEGES. (Without administrator access, the Scapy 
   library will throw a "Permission Denied" hardware binding error).
5. Run the application entry point:
    python main.py

6. Once the GUI dashboard launches, select your active Network Interface 
   Card (NIC) from the dropdown drop menu and hit 'Start Monitor' to 
   initialize the CNN-LSTM detection engine loop.
========================================================================
