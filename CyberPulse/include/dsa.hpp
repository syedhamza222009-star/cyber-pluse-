#pragma once
#include <vector>
#include <string>
#include <optional>
namespace dsa {
std::vector<int> bubbleSort(std::vector<int> a);
std::vector<int> selectionSort(std::vector<int> a);
std::vector<int> insertionSort(std::vector<int> a);
int linearSearch(const std::vector<int>& a, int target);
int binarySearch(std::vector<int> a, int target);
std::vector<int> run(const std::string& algorithm, const std::vector<int>& values, int target);
}
