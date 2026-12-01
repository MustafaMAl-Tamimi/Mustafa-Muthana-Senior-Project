#Import Necessary Libraries

import hashlib #For Generating Hash 
import json #For Creating and Using Json Files
import os #For Directory and File Handeling

baselineFile = "baseline.json" #Highlight Baseline File//If not Exist Create

def scanDirectoryHash(dirPath): #Scan Entire Directory & Calculate Hashes
    hashDict = {} #Empty Dictionary
    for root, directories, files in os.walk(dirPath): #Enumerate Entire Directory
        for file in files:
            path = os.path.join(root, file)
            hashDict[path] = calculateHash(path) #Calculate All Hashes
    return hashDict
    
    
def setBaselineDirectory(dirPath):
    if not os.path.isdir(dirPath): #Make Sure is a Directory
        print("No Such Directory!\n")
        return
    dirPath = normalizedPath(dirPath) #Normalize Path
    baseline = loadBaseline()
    baseline.update(scanDirectoryHash(dirPath))
    file = open(baselineFile, "w")
    json.dump(baseline, file) #Insert Directory Hashes into Json File
    file.close()
    
    
def checkDirectory(dirPath):
    if not os.path.isdir(dirPath): #Make Sure is a Directory
        print("No Such Directory!\n")
        return
    dirPath = normalizedPath(dirPath) #Normalize Path
    baseline = loadBaseline()
    newDirHash = scanDirectoryHash(dirPath) #Scan Directory Again
    oldDirHash = {}
    for path in baseline:
        if path.startswith(dirPath + os.sep): #Add Only Files in Directory
            oldDirHash[path] = baseline[path]
    changes = 0 #Calculate Number of Changes
    for path in newDirHash:
        if path not in oldDirHash: #New File Created
            print("New File: " + path + " Added!\n")
            changes += 1
        elif newDirHash[path] != oldDirHash[path]: #File Modified
            print("Modified: " + path + " Changed!\n")
            changes += 1
    for path in oldDirHash:
        if path not in newDirHash: #File Deleted
            print("Deleted: " + path)
            changes += 1
            
    if changes == 0:
        print("No Changes Have Been Made\n")
        
    else:
        print(str(changes) + " Changes Have Been Made")

def loadBaseline():
    if os.path.exists(baselineFile):
        with open(baselineFile, "r") as file:
            return json.load(file)
    else:  
        return {}

def normalizedPath(filePath): #Returns Absolute Path
    return os.path.abspath(filePath)
    
def calculateHash(filePath): #SHA256 Hash

  with open(filePath , "rb") as file: #Open and Read File
  
    fileCon = file.read()

  fileHash = hashlib.sha256(fileCon).hexdigest()
  
  return fileHash



#Set the Baseline Hash to Compare to Later

def setBaseline(filePath):
  if not os.path.isfile(filePath):
        print("No Such File!\n")
        return
  filePath = normalizedPath(filePath)
  fileHash = calculateHash(filePath)
  baseline = loadBaseline()
  baseline[filePath] = fileHash

  file = open(baselineFile, "w")
  
  json.dump(baseline, file)
  file.close()
  


#Check for File Changes by Comparing to Baseline

def checkFile(filePath):
    if not os.path.isfile(filePath):
        print("No Such File!\n")
        return
    filePath = normalizedPath(filePath)
    
    if os.path.exists(baselineFile):
        
        baseline = loadBaseline()



        if os.path.exists(filePath): #Make Sure File Exists
            if filePath in baseline: #Make Sure it is in Baseline
            
                newHash = calculateHash(filePath)
                oldHash = baseline[filePath] #Retrieve from Json File

                if oldHash == newHash:
                    
                    print("File is Unchanged!\n") #Success
                    
                else:
                    print("File has been Modified!\n") #Integrity Problem
                    
            else: 
                print("File not in Baseline!\n") 
                
        else:
            
            print("File does not Exist!\n") 
            
    else: 
        print("Baseline File does not Exist!\n")


#~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

#Display Choices
print("Choose an Option:\n")
print("1. Create a File Baseline\n")
print("2. Check File Integrity\n")
print("3. Create a Directory Baseline\n")
print("4. Check Directory Integrity\n")


choice = input()

if choice == "1":
    
  filePath = input("Insert File Path: ")
  setBaseline(filePath)


if choice == "2":
  
  filePath = input("Insert File Path: ")
  checkFile(filePath)

if choice == "3":
  
  directoryPath = input("Insert Directory Path: ")
  setBaselineDirectory(directoryPath)

if choice == "4":
  
  directoryPath = input("Insert Directory Path: ")
  checkDirectory(directoryPath)







