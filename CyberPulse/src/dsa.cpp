#include "dsa.hpp"
#include <algorithm>
#include <stdexcept>
namespace dsa {
std::vector<int> bubbleSort(std::vector<int> a) {
    for (size_t i=0;i<a.size();++i) {
        bool swapped=false;
        for (size_t j=0;j+1<a.size()-i;++j) if(a[j]>a[j+1]) { std::swap(a[j],a[j+1]); swapped=true; }
        if(!swapped) break;
    } return a;
}
std::vector<int> selectionSort(std::vector<int> a) {
    for(size_t i=0;i<a.size();++i) { size_t m=i; for(size_t j=i+1;j<a.size();++j) if(a[j]<a[m]) m=j; std::swap(a[i],a[m]); } return a;
}
std::vector<int> insertionSort(std::vector<int> a) {
    for(size_t i=1;i<a.size();++i) { int key=a[i]; int j=(int)i-1; while(j>=0 && a[j]>key) { a[j+1]=a[j]; --j; } a[j+1]=key; } return a;
}
int linearSearch(const std::vector<int>& a,int t) { for(size_t i=0;i<a.size();++i) if(a[i]==t) return (int)i; return -1; }
int binarySearch(std::vector<int> a,int t) { std::sort(a.begin(),a.end()); int l=0,r=(int)a.size()-1; while(l<=r){int m=l+(r-l)/2;if(a[m]==t)return m;if(a[m]<t)l=m+1;else r=m-1;}return -1; }
std::vector<int> run(const std::string& alg,const std::vector<int>& v,int target) {
    if(alg=="bubble") return bubbleSort(v);
    if(alg=="selection") return selectionSort(v);
    if(alg=="insertion") return insertionSort(v);
    if(alg=="linear") return {linearSearch(v,target)};
    if(alg=="binary") return {binarySearch(v,target)};
    throw std::invalid_argument("Unsupported algorithm");
}
}
